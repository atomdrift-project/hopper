package store

// Package rescan: queue as an operator's rescan the files whose package URL
// starts with a prefix, optionally only those atomscan rates hostile or
// suspicious, for when a package is in the news or its rules just changed.

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// PurlRescan selects the files QueuePurl queues.
type PurlRescan struct {
	// Before, when set, keeps only files not scanned since; files never
	// scanned are kept. Fixed across runs, it lets a run past Limit resume.
	Before time.Time
	// Prefix is matched against the versionless package URL, as plain text:
	// pkg:pypi/litellm also matches pkg:pypi/litellm-proxy.
	Prefix string
	// Class is "" for any verdict, or hostile, suspicious, or flagged (either).
	Class string
	// Label narrows to files with this label, e.g. bad; "" for any.
	Label string
	// Limit bounds how many files are queued, newest first.
	Limit int
}

// purlClasses maps PurlRescan.Class to the classes it accepts.
var purlClasses = map[string][]string{
	"":           nil,
	"hostile":    {"hostile"},
	"suspicious": {"suspicious"},
	"flagged":    {"hostile", "suspicious"},
}

// purlMatch selects files on disk whose name starts with $1, with label $2
// unless it is empty, whose default atomscan class is in $3 unless it is
// empty, and not scanned since $4 unless it is NULL. names has no index for a
// prefix, so it is read whole; a few million short rows take about a second.
var purlMatch = `FROM names n
	JOIN samples s ON s.name_id = n.id
	LEFT JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = ` + strconv.Itoa(atomscan) + `
	WHERE starts_with(n.name, $1)
	  AND ($2 = '' OR s.label::text = $2)
	  AND (coalesce(cardinality($3::text[]), 0) = 0 OR ` + defaultClassSQL("v", "") + `::text = ANY ($3))
	  AND ($4::timestamptz IS NULL
	    OR NOT EXISTS (SELECT 1 FROM scans sc WHERE sc.sample_id = s.id AND sc.scanned_at >= $4))
	  AND EXISTS (SELECT 1 FROM locations l WHERE l.sample_id = s.id)`

// QueuePurl queues as QueueRequested up to q.Limit files selected by q,
// newest first, and returns how many it queued. A file already queued is
// raised to QueueRequested if it waited lower, and its attempts and back-off
// are cleared, as Rescan does for one asked for by digest; such a file counts. With dryRun it
// queues nothing and returns how many match, ignoring the limit.
func (st *Store) QueuePurl(ctx context.Context, q PurlRescan, dryRun bool) (int64, error) {
	// A type and a slash at least, so a typo cannot queue a whole ecosystem's
	// neighbours or the corpus.
	body, isPurl := strings.CutPrefix(q.Prefix, "pkg:")
	typ, rest, ok := strings.Cut(body, "/")
	if !isPurl || !ok || typ == "" || rest == "" {
		return 0, fmt.Errorf("store: queue purl: %q is not pkg:<type>/<name prefix>", q.Prefix)
	}
	classes, ok := purlClasses[q.Class]
	if !ok {
		return 0, fmt.Errorf("store: queue purl: class %q is not hostile, suspicious or flagged", q.Class)
	}
	var before *time.Time
	if !q.Before.IsZero() {
		b := q.Before.UTC()
		before = &b
	}
	if dryRun {
		var n int64
		if err := st.pool.QueryRow(ctx, `SELECT count(*) `+purlMatch,
			q.Prefix, q.Label, classes, before).Scan(&n); err != nil {
			return 0, fmt.Errorf("store: queue purl: count: %w", err)
		}
		return n, nil
	}
	if q.Limit <= 0 {
		return 0, errors.New("store: queue purl: limit must be positive")
	}
	if err := st.requireRespacedQueue(ctx); err != nil {
		return 0, fmt.Errorf("store: queue purl: %w", err)
	}
	// Inserted in id order, as QueueSiblings does, so concurrent enqueues
	// take their key locks in one order. A row already at QueueRequested or
	// above with no failed attempts is left untouched and uncounted.
	tag, err := st.pool.Exec(ctx, `INSERT INTO queue (sample_id, priority)
		SELECT x.id, $6 FROM (
			SELECT s.id `+purlMatch+`
			ORDER BY s.id DESC LIMIT $5) x
		ORDER BY x.id
		ON CONFLICT (sample_id) DO UPDATE SET
			priority = EXCLUDED.priority, attempts = 0, retry_at = NULL
		WHERE queue.priority > EXCLUDED.priority OR queue.attempts > 0`,
		q.Prefix, q.Label, classes, before, q.Limit, int16(QueueRequested))
	if err != nil {
		return 0, fmt.Errorf("store: queue purl: %w", err)
	}
	return tag.RowsAffected(), nil
}
