package store

// Good-with-hostile backfill: rescan the good archives that hold a file rated
// hostile. Such a file takes no good label (cascade.go), and many of those
// verdicts are old ones that a current scan overturns. The archive is queued,
// not the file: most files inside archives have no path of their own to be
// read from, and the archive's scan judges each of them again.

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// goodWithHostile selects good top-level samples last scanned before $1 that
// directly list a file atomscan rates hostile.
var goodWithHostile = `FROM samples s
	JOIN scans sc ON sc.sample_id = s.id
	JOIN contents c ON c.parent_id = s.id
	WHERE s.label = 'good' AND sc.scanned_at < $1
	  AND EXISTS (SELECT 1 FROM locations l WHERE l.sample_id = s.id)
	  AND NOT EXISTS (SELECT 1 FROM queue q WHERE q.sample_id = s.id)
	  AND EXISTS (SELECT 1 FROM unnest(c.child_ids) AS u(id)
		JOIN verdicts v ON v.sample_id = u.id AND v.scanner_id = 1
		WHERE ` + defaultClassSQL("v", "") + ` = 'hostile')`

// QueueGoodWithHostile queues as QueueRequested up to limit good archives
// that hold a hostile file and were last scanned before before, most recently
// scanned first, and returns how many it queued. With dryRun it queues
// nothing and returns how many match, ignoring limit.
//
// Keep before fixed across runs, as for QueueStaleType: a rescanned
// archive's new scan is past it, so one whose file is still hostile is not
// queued again.
func (st *Store) QueueGoodWithHostile(ctx context.Context, before time.Time, limit int, dryRun bool) (int64, error) {
	if before.IsZero() {
		return 0, errors.New("store: queue good with hostile: no cutoff")
	}
	if dryRun {
		var n int64
		if err := st.pool.QueryRow(ctx, `SELECT count(*) `+goodWithHostile, before).Scan(&n); err != nil {
			return 0, fmt.Errorf("store: queue good with hostile: count: %w", err)
		}
		return n, nil
	}
	if limit <= 0 {
		return 0, fmt.Errorf("store: queue good with hostile: limit must be positive, got %d", limit)
	}
	if err := st.requireRespacedQueue(ctx); err != nil {
		return 0, fmt.Errorf("store: queue good with hostile: %w", err)
	}
	// Inserted in id order, as QueueSiblings does, so concurrent enqueues
	// take their key locks in one order.
	tag, err := st.pool.Exec(ctx, `INSERT INTO queue (sample_id, priority)
		SELECT x.id, $3 FROM (
			SELECT s.id `+goodWithHostile+`
			ORDER BY sc.scanned_at DESC LIMIT $2) x
		ORDER BY x.id
		ON CONFLICT (sample_id) DO NOTHING`, before, limit, int16(QueueRequested))
	if err != nil {
		return 0, fmt.Errorf("store: queue good with hostile: %w", err)
	}
	return tag.RowsAffected(), nil
}
