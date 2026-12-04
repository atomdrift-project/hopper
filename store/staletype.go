package store

// Stale-type backfill: rescan the labeled files of one type whose stored
// verdict predates a rules change, so model training reads current traits.
//
// Training reads each labeled sample's stored report. A rule fixed since the
// last scan stays in effect for that sample until it is rescanned: on
// 2026-12-02, 86% of labeled jpeg files were last scanned before July, and a
// jpeg-trailer trait removed since then still put 46 harmless archive scans
// at the top of the jpeg model's benign tail.

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// staleOfType selects labeled top-level samples of type $1, with label $2
// unless $2 is empty, last scanned before $3. samples_labeled_route covers
// (file_type, id) for the labeled rows, which are the ones training reads.
const staleOfType = `FROM samples s
	JOIN scans sc ON sc.sample_id = s.id
	WHERE s.file_type = $1 AND s.label IN ('bad', 'good')
	  AND ($2 = '' OR s.label::text = $2)
	  AND sc.scanned_at < $3
	  AND EXISTS (SELECT 1 FROM locations l WHERE l.sample_id = s.id)
	  AND NOT EXISTS (SELECT 1 FROM queue q WHERE q.sample_id = s.id)`

// QueueStaleType queues as QueueRequested up to limit labeled files of
// fileType whose last scan predates before, newest first, and returns how
// many it queued. A non-empty label ("bad" or "good") narrows it further.
// With dryRun it queues nothing and returns how many match, ignoring limit.
//
// The candidate rules match QueueGoModules: on disk, not already queued, and
// with a scans row, which also makes it top level. Keep before fixed across
// runs: a rescanned file's new scan is past it, so it never matches again.
func (st *Store) QueueStaleType(ctx context.Context, fileType string, before time.Time, label string, limit int, dryRun bool) (int64, error) {
	if fileType == "" {
		return 0, errors.New("store: queue stale type: no file type")
	}
	if before.IsZero() {
		return 0, errors.New("store: queue stale type: no cutoff")
	}
	if label != "" && label != "bad" && label != "good" {
		return 0, fmt.Errorf("store: queue stale type: label %q is not bad or good", label)
	}
	if dryRun {
		var n int64
		if err := st.pool.QueryRow(ctx, `SELECT count(*) `+staleOfType, fileType, label, before).Scan(&n); err != nil {
			return 0, fmt.Errorf("store: queue stale type: count: %w", err)
		}
		return n, nil
	}
	if limit <= 0 {
		return 0, fmt.Errorf("store: queue stale type: limit must be positive, got %d", limit)
	}
	if err := st.requireRespacedQueue(ctx); err != nil {
		return 0, fmt.Errorf("store: queue stale type: %w", err)
	}
	// Inserted in id order, as QueueSiblings does, so concurrent enqueues
	// take their key locks in one order.
	tag, err := st.pool.Exec(ctx, `INSERT INTO queue (sample_id, priority)
		SELECT x.id, $5 FROM (
			SELECT s.id `+staleOfType+`
			ORDER BY s.id DESC LIMIT $4) x
		ORDER BY x.id
		ON CONFLICT (sample_id) DO NOTHING`, fileType, label, before, limit, int16(QueueRequested))
	if err != nil {
		return 0, fmt.Errorf("store: queue stale type: %w", err)
	}
	return tag.RowsAffected(), nil
}

// requireRespacedQueue refuses a queue still in the 0-to-6 numbering from
// before 2026-11-27: the hopper serving it would sort QueueRequested's 20
// after every first scan and hand operator rescans out last. The test is
// respace's own, stuck rows included, so the two agree on the numbering.
func (st *Store) requireRespacedQueue(ctx context.Context) error {
	var unspaced bool
	if err := st.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM queue WHERE priority BETWEEN 1 AND 6)`).Scan(&unspaced); err != nil {
		return err
	}
	if unspaced {
		return errors.New("the queue still holds priorities from before the 2026-11-27 respacing, " +
			"so the hopper serving it would hand these out last; deploy hopper first")
	}
	return nil
}
