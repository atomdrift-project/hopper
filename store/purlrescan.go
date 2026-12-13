package store

// Package rescan: queue as an operator's rescan the files whose package URL
// starts with a prefix, optionally only those atomscan rates hostile or
// suspicious, or that no sighting names, for when a package is in the news,
// its rules just changed, or detections nothing corroborates need a second look.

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
	// pkg:pypi/litellm also matches pkg:pypi/litellm-proxy. A bare type,
	// pkg:pypi, is read as pkg:pypi/; pkg: alone matches every package.
	Prefix string
	// Class is "" for any verdict, or hostile, suspicious, or flagged (either).
	Class string
	// Label narrows to files with this label, e.g. bad; "" for any.
	Label string
	// Limit bounds how many files are queued, newest first.
	Limit int
	// Unlabeled keeps only files no person has labeled: unknown, or sighted
	// (a feed's claim), as flaggedRanks reads it. Not with Label.
	Unlabeled bool
	// Unsighted keeps only files no sighting names, by digest or by release
	// (schema.sql, named()).
	Unsighted bool
}

// purlClasses maps PurlRescan.Class to the classes it accepts.
var purlClasses = map[string][]string{
	"":           nil,
	"hostile":    {"hostile"},
	"suspicious": {"suspicious"},
	"flagged":    {"hostile", "suspicious"},
}

// purlPrefix checks a PurlRescan.Prefix and returns it as matched.
func purlPrefix(p string) (string, error) {
	body, ok := strings.CutPrefix(p, "pkg:")
	if !ok || strings.HasPrefix(body, "/") {
		return "", fmt.Errorf("%q is not pkg:, pkg:<type> or pkg:<type>/<name prefix>", p)
	}
	if body != "" && !strings.Contains(body, "/") {
		return p + "/", nil // pkg:pypi must not match pkg:pypix
	}
	return p, nil
}

// purlMatch returns the FROM and WHERE of the files q selects, on disk, and
// the arguments they bind as $1 onward.
//
// With a class, verdicts lead: the default class is spelled as
// verdicts_default_flagged indexes it, with its predicate, so the planner
// reads only flagged files. Without one, names lead; names has no index for
// a prefix, so it is read whole, a few million short rows in about a second.
func purlMatch(q PurlRescan, prefix string, classes []string) (match string, args []any) {
	args = []any{prefix}
	bind := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	var b strings.Builder
	if classes != nil {
		class := defaultClassSQL("v", "")
		b.WriteString(`FROM verdicts v
	JOIN samples s ON s.id = v.sample_id
	JOIN names n ON n.id = s.name_id
	WHERE v.scanner_id = ` + strconv.Itoa(atomscan) + ` AND ` + class + ` <> 'benign'
	  AND ` + class + ` = ANY (` + bind(classes) + `::class[])
	  AND starts_with(n.name, $1)`)
	} else {
		b.WriteString(`FROM names n
	JOIN samples s ON s.name_id = n.id
	WHERE starts_with(n.name, $1)`)
	}
	if q.Label != "" {
		b.WriteString("\n\t  AND s.label::text = " + bind(q.Label))
	}
	if q.Unlabeled {
		b.WriteString("\n\t  AND s.label IN ('unknown', 'sighted')")
	}
	if !q.Before.IsZero() {
		b.WriteString("\n\t  AND NOT EXISTS (SELECT 1 FROM scans sc WHERE sc.sample_id = s.id AND sc.scanned_at >= " +
			bind(q.Before.UTC()) + ")")
	}
	if q.Unsighted {
		b.WriteString("\n\t  AND NOT named(s.sha256, s.name_id, s.version)")
	}
	b.WriteString("\n\t  AND EXISTS (SELECT 1 FROM locations l WHERE l.sample_id = s.id)")
	return b.String(), args
}

// QueuePurl queues as QueueRequested up to q.Limit files selected by q,
// newest first, and returns how many it queued. A file already queued is
// raised to QueueRequested if it waited lower, and its attempts and back-off
// are cleared, as Rescan does for one asked for by digest; such a file
// counts. With dryRun it queues nothing and returns how many match, ignoring
// the limit.
func (st *Store) QueuePurl(ctx context.Context, q PurlRescan, dryRun bool) (int64, error) {
	prefix, err := purlPrefix(q.Prefix)
	if err != nil {
		return 0, fmt.Errorf("store: queue purl: %w", err)
	}
	if q.Unlabeled && q.Label != "" {
		return 0, errors.New("store: queue purl: a label and unlabeled together")
	}
	classes, ok := purlClasses[q.Class]
	if !ok {
		return 0, fmt.Errorf("store: queue purl: class %q is not hostile, suspicious or flagged", q.Class)
	}
	match, args := purlMatch(q, prefix, classes)
	if dryRun {
		var n int64
		if err := st.pool.QueryRow(ctx, `SELECT count(*) `+match, args...).Scan(&n); err != nil {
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
	n := len(args)
	args = append(args, q.Limit, int16(QueueRequested))
	// Inserted in id order, as QueueSiblings does, so concurrent enqueues
	// take their key locks in one order. A row already at QueueRequested or
	// above with no failed attempts is left untouched and uncounted.
	tag, err := st.pool.Exec(ctx, `INSERT INTO queue (sample_id, priority)
		SELECT x.id, $`+strconv.Itoa(n+2)+` FROM (
			SELECT s.id `+match+`
			ORDER BY s.id DESC LIMIT $`+strconv.Itoa(n+1)+`) x
		ORDER BY x.id
		ON CONFLICT (sample_id) DO UPDATE SET
			priority = EXCLUDED.priority, attempts = 0, retry_at = NULL
		WHERE queue.priority > EXCLUDED.priority OR queue.attempts > 0`, args...)
	if err != nil {
		return 0, fmt.Errorf("store: queue purl: %w", err)
	}
	return tag.RowsAffected(), nil
}
