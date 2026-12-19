package store

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/atomdrift-project/hopper/pkgparse"
)

// Change names a file whose served answer a commit changed: what a lookup of
// it returns, and so what a cache in front of the lookups (beamline's) holds.
type Change struct {
	// PURL is the release the file belongs to, name@version; empty for a
	// loose file or a release with no version.
	PURL string
	// Why is "label" for a review that changed, "verdict" for atomscan's.
	Why string
	// From and To are what a lookup served before and after: the review
	// label for a label change, the severity for a verdict change, "none"
	// when there was none. They are for the log.
	From, To string
	SHA256   []byte
}

// moved is a file whose served answer changed, from what to what (Change).
type moved struct {
	from, to string
	id       int64
}

// servedClassSQL is the severity a lookup of the atomscan verdict row
// aliased alias is served at: its fires_at read at the cutoff the lookup
// serves beside it (cutoff, else the earlier default_fpr spelling, else 25),
// with the suspicious band reaching 32 times the cutoff and at least 500, as
// scan's suspicious_ceiling and beamline's band() read it. A verdict without
// a level is served its recorded class, "none" without one (a failed scan).
// It is never null. A change of this is what a verdict
// change announces: a level that moves inside its band, a cutoff spelled
// anew, or another juror deciding the same class changes no severity a
// cache holds, and a rescan of the corpus does all three to most files.
func servedClassSQL(alias string) string {
	// A summary is hopper's own writing, but a cast that fails would undo the
	// whole write, so a value that is not a number is read as absent.
	field := func(key string) string {
		return "CASE jsonb_typeof(" + alias + ".summary->'" + key + "') WHEN 'number' THEN (" + alias + ".summary->>'" + key + "')::numeric END"
	}
	cutoff := "coalesce(" + field("cutoff") + ", " + field("default_fpr") + ", 25)"
	level := alias + ".fires_at"
	return "(CASE WHEN " + level + " IS NULL THEN coalesce(" + alias + ".class::text, 'none')" +
		" WHEN " + level + " < 0 THEN 'benign'" +
		" WHEN " + level + " <= " + cutoff + " THEN 'hostile'" +
		" WHEN " + level + " <= greatest(500, 32 * " + cutoff + ") THEN 'suspicious'" +
		" ELSE 'benign' END)"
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

// servedLabel is Served for the log: "none" where no review is served.
func servedLabel(label, source string) string {
	return cmp.Or(Served(label, source), "none")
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
func (r *relabels) serving() []moved {
	var served []moved
	for i, id := range r.ids {
		if relabelServes(r.oldLabels[i], r.oldSources[i], r.newLabels[i], r.newSources[i]) {
			from, to := servedLabel(r.oldLabels[i], r.oldSources[i]), servedLabel(r.newLabels[i], r.newSources[i])
			served = append(served, moved{from: from, to: to, id: id})
		}
	}
	return served
}

// notify tells OnChange's function of the files whose served answer a
// committed transaction changed. The commit stands whatever happens here: a
// failure to read the files back is logged, and their caches expire on their
// own.
func (st *Store) notify(ctx context.Context, why string, files []moved) {
	if st.changed == nil || len(files) == 0 {
		return
	}
	changes, err := st.changes(ctx, why, files)
	if err != nil {
		slog.WarnContext(ctx, "store: served answer changed, but its files could not be read back to announce it",
			"why", why, "files", len(files), "error", err)
		return
	}
	st.changed(ctx, changes)
}

func (st *Store) changes(ctx context.Context, why string, files []moved) ([]Change, error) {
	ids := make([]int64, len(files))
	how := make(map[int64]moved, len(files))
	for i, f := range files {
		ids[i] = f.id
		how[f.id] = f
	}
	rows, err := st.pool.Query(ctx, `SELECT s.id, s.sha256, coalesce(n.name, ''), s.version
		FROM samples s LEFT JOIN names n ON n.id = s.name_id WHERE s.id = ANY($1)`, ids)
	if err != nil {
		return nil, fmt.Errorf("store: changes: %w", err)
	}
	defer rows.Close()
	changes := make([]Change, 0, len(files))
	for rows.Next() {
		var (
			c             = Change{Why: why}
			id            int64
			name, version string
		)
		if err := rows.Scan(&id, &c.SHA256, &name, &version); err != nil {
			return nil, fmt.Errorf("store: changes: %w", err)
		}
		c.From, c.To = how[id].from, how[id].to
		if strings.HasPrefix(name, "pkg:") && version != "" {
			c.PURL = pkgparse.PURLWithVersion(name, version)
		}
		changes = append(changes, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: changes: %w", err)
	}
	return changes, nil
}
