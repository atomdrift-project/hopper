package store

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

// Change names a file whose served answer a commit changed: what a lookup of
// it returns, and so what a cache in front of the lookups (beamline's) holds.
type Change struct {
	// PURL is the release the file belongs to, name@version; empty for a
	// loose file or a release with no version.
	PURL string
	// Why is "label" for a review that changed, "verdict" for atomscan's.
	Why    string
	SHA256 []byte
}

// OnChange sets fn to be told, after each commit, of the files whose served
// answer it changed. Set it before the Store is used. fn runs on the writer's
// goroutine, with the writer's context, after its transaction has committed,
// so it must not block: queue the work and return.
func (st *Store) OnChange(fn func(context.Context, []Change)) { st.changed = fn }

// Served is the review a lookup reports for a file labelled label by source:
// good, bad or dual-use when a review (Reviewed) settled it, "" otherwise. A
// pool's label is never served, nor a review that settled nothing.
func Served(label, source string) string {
	if !Reviewed(source) {
		return ""
	}
	switch label {
	case "good", "bad", "dual-use":
		return label
	}
	return ""
}

// relabelServes reports whether a label change changes what a lookup serves,
// and is worth telling a cache about. A file that was served no review and is
// now reviewed good is not, unless a pool had called it bad: otherwise what
// the cache holds for it only goes on until it expires, and the bulk
// promotions of unknown files that do this would cost a purge each.
func relabelServes(oldLabel, oldSource, newLabel, newSource string) bool {
	was, now := Served(oldLabel, oldSource), Served(newLabel, newSource)
	return was != now && (was != "" || now != "good" || oldLabel == "bad")
}

// relabels are the label changes one statement made, as parallel arrays:
// each file, and the label and source it went from and to.
type relabels struct {
	ids                                          []int64
	oldLabels, oldSources, newLabels, newSources []string
}

// dest is where a statement's five arrays are scanned, in field order.
func (r *relabels) dest() []any {
	return []any{&r.ids, &r.oldLabels, &r.oldSources, &r.newLabels, &r.newSources}
}

// serving returns the files whose label change changes what a lookup serves
// (relabelServes).
func (r *relabels) serving() []int64 {
	var served []int64
	for i, id := range r.ids {
		if relabelServes(r.oldLabels[i], r.oldSources[i], r.newLabels[i], r.newSources[i]) {
			served = append(served, id)
		}
	}
	return served
}

// notify tells OnChange's function of the files ids whose served answer a
// committed transaction changed. The commit stands whatever happens here: a
// failure to read the files back is logged, and their caches expire on their
// own.
func (st *Store) notify(ctx context.Context, why string, ids []int64) {
	if st.changed == nil || len(ids) == 0 {
		return
	}
	changes, err := st.changes(ctx, why, ids)
	if err != nil {
		slog.WarnContext(ctx, "store: served answer changed, but its files could not be read back to announce it",
			"why", why, "files", len(ids), "error", err)
		return
	}
	st.changed(ctx, changes)
}

func (st *Store) changes(ctx context.Context, why string, ids []int64) ([]Change, error) {
	rows, err := st.pool.Query(ctx, `SELECT s.sha256, coalesce(n.name, ''), s.version
		FROM samples s LEFT JOIN names n ON n.id = s.name_id WHERE s.id = ANY($1)`, ids)
	if err != nil {
		return nil, fmt.Errorf("store: changes: %w", err)
	}
	defer rows.Close()
	changes := make([]Change, 0, len(ids))
	for rows.Next() {
		var (
			c             = Change{Why: why}
			name, version string
		)
		if err := rows.Scan(&c.SHA256, &name, &version); err != nil {
			return nil, fmt.Errorf("store: changes: %w", err)
		}
		if strings.HasPrefix(name, "pkg:") && version != "" {
			c.PURL = name + "@" + version
		}
		changes = append(changes, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: changes: %w", err)
	}
	return changes, nil
}
