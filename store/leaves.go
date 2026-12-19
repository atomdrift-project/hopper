package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// A leaf is a payload carved or decoded out of a file (a `##` member). It
// gets its parent from its holder's result, which lists it among the holder's
// members. From 2026-12-03 scan also uploaded the leaves its result did not
// list. Those arrived with no parent, name or URL: top-level files that
// nobody published, filling the feed. OrphanLeaves finds them so they can be
// dropped.

// orphanLeafName matches the name scan gives a leaf it uploads (scan's
// leaf_filename): the holder's name, then -<how>-<type>.<offset> for each
// step that produced it.
const orphanLeafName = `-(embedded|decoded)-[A-Za-z0-9_+~-]+\.0x[0-9a-f]+$`

// orphanLeavesSQL selects up to $4 orphan leaves created at or after $2, in
// id order, with ids at or above $1 (the window's lowest, see idAt) and above
// $3 (where the last batch stopped). A file anything else accounts for is
// not an orphan: a list that holds it, a list it holds (its members would be
// left without a parent), a label, a sighting, or a gauntlet run. A fetched
// dependency always has a name or URL, so none is a leaf here.
const orphanLeavesSQL = `SELECT s.id FROM samples s
	WHERE s.id >= $1 AND s.id > $3 AND s.created_at >= $2
	  AND s.label = 'unknown' AND s.name_id IS NULL AND s.url IS NULL
	  AND starts_with(s.provenance->'fetch'->>'collector', 'scan+')
	  AND s.provenance->'artifact'->>'filename' ~ '` + orphanLeafName + `'
	  AND NOT EXISTS (SELECT 1 FROM contents c WHERE c.child_ids @> ARRAY[s.id])
	  AND NOT EXISTS (SELECT 1 FROM contents c WHERE c.parent_id = s.id AND cardinality(c.child_ids) > 0)
	  AND NOT EXISTS (SELECT 1 FROM sightings g WHERE g.subject = encode(s.sha256, 'hex'))
	  AND NOT EXISTS (SELECT 1 FROM gauntlet_samples gs WHERE gs.sha256 = encode(s.sha256, 'hex'))
	ORDER BY s.id
	LIMIT $4`

// sampleTables are the tables keyed by a sample's id that a drop clears
// before its samples rows (see dropSamples). Appeals go by cascade.
var sampleTables = []string{
	"verdicts", "claims", "refs", "reports", "scans", "sample_facets", "queue", "llm_attempts", "llm_inputs",
}

// dropSamples removes the samples ids and every catalog row keyed by them,
// their member lists included, and returns the stored paths of their bytes
// for the caller to remove: the store holds the catalog, not the files. The
// caller has chosen ids it may drop, under lock.
func dropSamples(ctx context.Context, tx pgx.Tx, ids []int64) ([]string, error) {
	for _, table := range sampleTables {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE sample_id = ANY($1)`, ids); err != nil {
			return nil, fmt.Errorf("%s: %w", table, err)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM contents WHERE parent_id = ANY($1)`, ids); err != nil {
		return nil, fmt.Errorf("contents: %w", err)
	}
	rows, err := tx.Query(ctx, `DELETE FROM locations WHERE sample_id = ANY($1) RETURNING path`, ids)
	if err != nil {
		return nil, fmt.Errorf("locations: %w", err)
	}
	paths, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("locations: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM samples WHERE id = ANY($1)`, ids); err != nil {
		return nil, fmt.Errorf("samples: %w", err)
	}
	return paths, nil
}

// OrphanLeafBatch is one batch of [Store.OrphanLeaves].
type OrphanLeafBatch struct {
	// IDs are the orphan leaves found, in id order.
	IDs []int64
	// Paths are where their bytes are stored, for the caller to remove: the
	// store holds the catalog, not the files.
	Paths []string
	// Last is the highest id the batch reached; pass it as the next batch's
	// after. Zero when the batch found nothing.
	Last int64
}

// OrphanLeaves finds up to limit orphan leaves created at or after since,
// above id after (zero to start at since), and drops them when drop is set.
// A drop removes each one's catalog rows in one transaction and re-selects
// under lock, so a leaf that gained a parent since the last look is kept.
// Without drop it only reports. Batches repeat until one comes back empty.
func (st *Store) OrphanLeaves(ctx context.Context, since time.Time, after int64, limit int, drop bool) (OrphanLeafBatch, error) {
	if limit < 1 {
		return OrphanLeafBatch{}, fmt.Errorf("store: orphan leaves: limit %d", limit)
	}
	ids, err := st.idsBetween(ctx, since, time.Time{})
	if err != nil {
		return OrphanLeafBatch{}, err
	}
	lo := max(ids.lo-windowSlack, 0)
	lock := ""
	if drop {
		lock = " FOR UPDATE OF s"
	}
	var batch OrphanLeafBatch
	err = pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, orphanLeavesSQL+lock, lo, since, after, limit)
		if err != nil {
			return err
		}
		if batch.IDs, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil || len(batch.IDs) == 0 {
			return err
		}
		batch.Last = batch.IDs[len(batch.IDs)-1]
		if !drop {
			rows, err = tx.Query(ctx, `SELECT path FROM locations WHERE sample_id = ANY($1) ORDER BY path`, batch.IDs)
			if err != nil {
				return fmt.Errorf("locations: %w", err)
			}
			batch.Paths, err = pgx.CollectRows(rows, pgx.RowTo[string])
			return err
		}
		// An empty list is all a leaf here can hold (see orphanLeavesSQL).
		batch.Paths, err = dropSamples(ctx, tx, batch.IDs)
		return err
	})
	if err != nil {
		return OrphanLeafBatch{}, fmt.Errorf("store: orphan leaves: %w", err)
	}
	return batch, nil
}
