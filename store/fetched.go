package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// A fetch loop fills the corpus with pages a scan fetched from one site:
// from 2026-10-01 scan workers fetched Dropbox's "too much traffic" page,
// which echoes the URL asked for; the URLs read back out of it, mangled, were
// fetched again, and each fetch was a new page. FetchedPages finds what such
// a loop left behind, by the directory its uploads are stored in, so it can
// be dropped.

// fetchedWindowSQL reads up to $3 stored paths above $1 and below $2, in path
// order: the window one batch looks at.
const fetchedWindowSQL = `SELECT path, sample_id FROM locations
	WHERE path > $1 AND path < $2 ORDER BY path LIMIT $3`

// unaccounted holds for a sample s that nothing outside the loop accounts
// for: no judgement against it, no appeal or report about it, no sighting or
// gauntlet run of it.
const unaccounted = `NOT EXISTS (SELECT 1 FROM verdicts v WHERE v.sample_id = s.id AND v.class <> 'benign')
	  AND NOT EXISTS (SELECT 1 FROM appeals a WHERE a.sample_id = s.id)
	  AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id)
	  AND NOT EXISTS (SELECT 1 FROM sightings g WHERE g.subject = encode(s.sha256, 'hex'))
	  AND NOT EXISTS (SELECT 1 FROM gauntlet_samples gs WHERE gs.sha256 = encode(s.sha256, 'hex'))`

// fetchedPagesSQL keeps, of the samples $1, the unlabelled ones a scan
// fetched by URL at or after $2 (matching optional file_type $3 and URL
// prefix $4 filters) that no list holds and nothing else accounts for. A list
// of their own goes with them, and so do its members that fetchedMembersSQL
// picks.
const fetchedPagesSQL = `SELECT s.id FROM samples s
	WHERE s.id = ANY($1) AND s.created_at >= $2
	  AND s.label = 'unknown' AND s.url IS NOT NULL
	  AND starts_with(s.provenance->'fetch'->>'collector', 'scan+')
	  AND (coalesce(cardinality($3::text[]), 0) = 0 OR s.file_type = ANY($3::text[]))
	  AND (coalesce(cardinality($4::text[]), 0) = 0 OR EXISTS (
	      SELECT 1 FROM unnest($4::text[]) AS p WHERE starts_with(s.url, p)
	  ))
	  AND NOT EXISTS (SELECT 1 FROM contents c WHERE c.child_ids @> ARRAY[s.id])
	  AND ` + unaccounted + `
	ORDER BY s.id`

// fetchedMembersSQL picks, of the members the pages $1 list, those left with
// nothing once the pages go: no list but theirs holds them, no file of their
// own is stored, they hold no members, and nothing else accounts for them.
const fetchedMembersSQL = `SELECT s.id FROM samples s
	WHERE s.id = ANY(ARRAY(SELECT unnest(c.child_ids) FROM contents c WHERE c.parent_id = ANY($1)))
	  AND s.label = 'unknown'
	  AND NOT EXISTS (SELECT 1 FROM contents c WHERE c.child_ids @> ARRAY[s.id] AND c.parent_id <> ALL($1))
	  AND NOT EXISTS (SELECT 1 FROM contents c WHERE c.parent_id = s.id AND cardinality(c.child_ids) > 0)
	  AND NOT EXISTS (SELECT 1 FROM locations l WHERE l.sample_id = s.id)
	  AND ` + unaccounted + `
	ORDER BY s.id`

// FetchedFilter narrows [Store.FetchedPages] beyond the directory prefix and
// creation time. Empty slices match everything.
type FetchedFilter struct {
	// FileTypes, when non-empty, keeps only samples whose file_type is listed
	// (e.g. ["html"]).
	FileTypes []string
	// URLPrefixes, when non-empty, keeps only samples whose url starts with at
	// least one prefix (e.g. ["https://github.com/"]).
	URLPrefixes []string
}

// FetchedBatch is one batch of [Store.FetchedPages].
type FetchedBatch struct {
	// Last is the last path the window read; pass it as the next batch's
	// after. Empty when the window found no paths.
	Last string
	// Pages are the fetched samples found, in id order.
	Pages []int64
	// Members are the samples only the pages listed, in id order.
	Members []int64
	// Paths are where the pages' bytes are stored, for the caller to
	// remove: the store holds the catalog, not the files.
	Paths []string
	// Kept counts the other samples stored in the window: ones the rules
	// keep.
	Kept int
}

// FetchedPages looks at the next limit stored paths under the directory
// prefix (which ends in a slash) above after, and finds the pages a scan
// fetched at or after since that the rules let go, along with the members
// only they list; it drops them all when drop is set. A drop removes their
// catalog rows in one transaction and re-selects under lock, so a sample
// something came to account for since the last look is kept. Without drop
// it only reports, and counts only the members no page outside the batch
// lists. Batches repeat until Last comes back empty.
func (st *Store) FetchedPages(
	ctx context.Context, prefix string, since time.Time, filter FetchedFilter, after string, limit int, drop bool,
) (FetchedBatch, error) {
	dir, ok := strings.CutSuffix(prefix, "/")
	if !ok || dir == "" {
		return FetchedBatch{}, fmt.Errorf("store: fetched pages: prefix %q is not a directory", prefix)
	}
	if limit < 1 {
		return FetchedBatch{}, fmt.Errorf("store: fetched pages: limit %d", limit)
	}
	if slices.Contains(filter.FileTypes, "") {
		return FetchedBatch{}, errors.New("store: fetched pages: empty file type in filter")
	}
	if slices.Contains(filter.URLPrefixes, "") {
		return FetchedBatch{}, errors.New("store: fetched pages: empty URL prefix in filter")
	}
	fileTypes := filter.FileTypes
	if fileTypes == nil {
		fileTypes = []string{}
	}
	urlPrefixes := filter.URLPrefixes
	if urlPrefixes == nil {
		urlPrefixes = []string{}
	}
	lock := ""
	if drop {
		lock = " FOR UPDATE OF s"
	}
	var batch FetchedBatch
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		// "0" is the byte after "/", so every path under prefix sorts below it.
		rows, err := tx.Query(ctx, fetchedWindowSQL, max(after, prefix), dir+"0", limit)
		if err != nil {
			return fmt.Errorf("window: %w", err)
		}
		seen := map[int64]bool{}
		var ids []int64
		var path string
		var id int64
		_, err = pgx.ForEachRow(rows, []any{&path, &id}, func() error {
			batch.Last = path
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
			return nil
		})
		if err != nil || len(ids) == 0 {
			return err
		}
		if rows, err = tx.Query(ctx, fetchedPagesSQL+lock, ids, since, fileTypes, urlPrefixes); err != nil {
			return fmt.Errorf("pages: %w", err)
		}
		if batch.Pages, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
			return fmt.Errorf("pages: %w", err)
		}
		batch.Kept = len(ids) - len(batch.Pages)
		if len(batch.Pages) == 0 {
			return nil
		}
		if rows, err = tx.Query(ctx, fetchedMembersSQL+lock, batch.Pages); err != nil {
			return fmt.Errorf("members: %w", err)
		}
		if batch.Members, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
			return fmt.Errorf("members: %w", err)
		}
		if !drop {
			rows, err = tx.Query(ctx, `SELECT path FROM locations WHERE sample_id = ANY($1) ORDER BY path`, batch.Pages)
			if err != nil {
				return fmt.Errorf("locations: %w", err)
			}
			batch.Paths, err = pgx.CollectRows(rows, pgx.RowTo[string])
			return err
		}
		// Members have no paths of their own (fetchedMembersSQL).
		batch.Paths, err = dropSamples(ctx, tx, slices.Concat(batch.Pages, batch.Members))
		return err
	})
	if err != nil {
		return FetchedBatch{}, fmt.Errorf("store: fetched pages: %w", err)
	}
	return batch, nil
}
