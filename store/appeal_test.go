package store

import (
	"context"
	"slices"
	"testing"
	"time"
)

// appealAt files oid's appeal of the file bytes as made ago.
func appealAt(ctx context.Context, t *testing.T, st *Store, bytes, oid string, ago time.Duration) {
	t.Helper()
	if _, err := st.pool.Exec(ctx, `INSERT INTO appeals (sample_id, oid, created_at)
		SELECT id, $2, $3 FROM samples WHERE sha256 = $1`, digestOf(bytes), oid, time.Now().Add(-ago)); err != nil {
		t.Fatal(err)
	}
}

// Appeal decides in order: no file, a good label, this organisation's
// appeal already reviewed, and otherwise an open appeal. Only the last
// writes, and repeating it keeps the first appeal's time.
func TestAppeal(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	world(ctx, t, st, base("flagged", "bad"), base("cleared", "good"))
	rows := func() int {
		t.Helper()
		var n int
		if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM appeals`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	appeal := func(bytes, oid, want string) {
		t.Helper()
		got, err := st.Appeal(ctx, digestOf(bytes), oid)
		if err != nil || got != want {
			t.Errorf("appeal of %q by %s = %q, %v; want %q", bytes, oid, got, err, want)
		}
	}

	appeal("not held", "org-a", AppealUnanalyzed)
	appeal("cleared", "org-a", AppealCleared)
	if n := rows(); n != 0 {
		t.Fatalf("%d appeals recorded, want none for an unheld or good file", n)
	}

	appeal("flagged", "org-a", AppealQueued)
	if _, err := st.pool.Exec(ctx, `UPDATE appeals SET created_at = now() - interval '2 hours'`); err != nil {
		t.Fatal(err)
	}
	appeal("flagged", "org-a", AppealQueued) // still open: answered queued, written once
	var age time.Duration
	if err := st.pool.QueryRow(ctx, `SELECT extract(epoch FROM now() - created_at)::bigint * 1000000000 FROM appeals`).
		Scan(&age); err != nil || age < time.Hour {
		t.Errorf("open appeal is %v old, %v; want its first time kept", age, err)
	}
	if n := rows(); n != 1 {
		t.Errorf("%d appeals recorded, want 1", n)
	}

	// Reviewed, the label stands: org-a's appeal is answered for good, while
	// another organisation's is a new one.
	report(ctx, t, st, "flagged", "appeal", hour)
	appeal("flagged", "org-a", AppealUpheld)
	appeal("flagged", "org-b", AppealQueued)
	if n := rows(); n != 2 {
		t.Errorf("%d appeals recorded, want 2", n)
	}
	// A report of another queue reviews no appeal.
	world(ctx, t, st, base("other review", "bad"))
	appeal("other review", "org-a", AppealQueued)
	report(ctx, t, st, "other review", "bad", 0)
	appeal("other review", "org-a", AppealQueued)

	// A good ruling clears the file whatever was appealed before.
	if _, err := st.pool.Exec(ctx, `UPDATE samples SET label = 'good' WHERE sha256 = $1`, digestOf("flagged")); err != nil {
		t.Fatal(err)
	}
	appeal("flagged", "org-a", AppealCleared)
	appeal("flagged", "org-c", AppealCleared)
}

// The appeal queue holds the files with an open appeal that are not labelled
// good, the files sharing the crit 4+ trait most of them carry first, then
// by how many organisations wait on each, then by the oldest wait.
func TestTriageAppeal(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	fired := func(bytes, label, top string) *fixture {
		return with(base(bytes, label), func(f *fixture) { f.atomscan, f.top = "hostile", top })
	}
	const (
		overfires = `[{"id":"a::overfires","crit":4},{"id":"c::weak","crit":3}]`
		other     = `[{"id":"b::other","crit":5}]`
		weak      = `[{"id":"c::weak","crit":3}]`
	)
	names := world(ctx, t, st,
		fired("shared one", "bad", overfires),
		fired("shared two", "unknown", overfires),
		fired("crowded", "bad", other),
		fired("patient", "bad", weak),
		fired("reopened", "bad", weak),
		fired("lone", "bad", weak),
		fired("drained", "bad", other),
		fired("cleared", "good", other),
		fired("unappealed", "bad", other),
		fired("reopened today", "bad", weak),
		fired("went missing", "bad", other),
		fired("ruled dual-use", "dual-use", weak),
	)
	appealAt(ctx, t, st, "shared one", "org-a", 2*hour)
	appealAt(ctx, t, st, "shared one", "org-b", 3*hour)
	appealAt(ctx, t, st, "shared two", "org-a", 8*hour)
	for _, org := range []string{"org-a", "org-b", "org-c"} {
		appealAt(ctx, t, st, "crowded", org, hour)
	}
	appealAt(ctx, t, st, "patient", "org-a", 20*hour)
	appealAt(ctx, t, st, "patient", "org-b", 20*hour)
	// Reviewed for org-a, appealed since by org-b: open, for one organisation.
	appealAt(ctx, t, st, "reopened", "org-a", 200*hour)
	report(ctx, t, st, "reopened", "appeal", 100*hour)
	appealAt(ctx, t, st, "reopened", "org-b", 50*hour)
	appealAt(ctx, t, st, "lone", "org-a", 10*hour)
	appealAt(ctx, t, st, "drained", "org-a", 200*hour)
	appealAt(ctx, t, st, "drained", "org-b", 150*hour)
	report(ctx, t, st, "drained", "appeal", 100*hour)
	appealAt(ctx, t, st, "cleared", "org-a", hour)
	appealAt(ctx, t, st, "cleared", "org-b", hour)
	// Reviewed since its last scan and appealed again since: open, with no
	// cooldown, or the second organisation would wait for the next rescan.
	appealAt(ctx, t, st, "reopened today", "org-a", 5*hour)
	report(ctx, t, st, "reopened today", "appeal", hour/2)
	appealAt(ctx, t, st, "reopened today", "org-b", hour/4)
	// Its bytes could not be served: parked for 72 hours.
	appealAt(ctx, t, st, "went missing", "org-a", 5*hour)
	report(ctx, t, st, "went missing", "missing", hour)
	// Kept out of routine triage, but an appeal of the ruling is heard.
	appealAt(ctx, t, st, "ruled dual-use", "org-a", 30*hour)

	// b::other is on four appealed files, but only one is open, so
	// a::overfires, on two open ones, leads; c::weak is under crit 4.
	want := []string{"shared one", "shared two", "crowded", "patient", "reopened", "ruled dual-use", "lone", "reopened today"}
	if got := queued(ctx, t, st, "appeal", names...); !slices.Equal(got, want) {
		t.Errorf("appeal = %q, want %q", got, want)
	}
	if depth, capped, err := st.TriageDepth(ctx, "appeal"); err != nil || depth != int64(len(want)) || capped {
		t.Errorf("depth = %d (capped %v), %v; want %d", depth, capped, err, len(want))
	}

	// The review drains the file; with a::overfires on one open file the
	// trait no longer outranks the organisations waiting.
	report(ctx, t, st, "shared one", "appeal", 0)
	want = []string{"shared two", "crowded", "patient", "reopened", "ruled dual-use", "lone", "reopened today"}
	if got := queued(ctx, t, st, "appeal", names...); !slices.Equal(got, want) {
		t.Errorf("after a review, appeal = %q, want %q", got, want)
	}
}

// Upgrade makes appeals on a database made before it, as schema.sql does.
func TestUpgradeAppeals(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	def := func() []string {
		t.Helper()
		rows, err := st.pool.Query(ctx, `SELECT a.attname || ' ' || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull ||
				' ' || coalesce(pg_get_expr(d.adbin, d.adrelid), '')
			FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
			WHERE a.attrelid = 'appeals'::regclass AND a.attnum > 0 AND NOT a.attisdropped
			UNION ALL SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'appeals'::regclass
			ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	fresh := def()
	if _, err := st.pool.Exec(ctx, `DROP TABLE appeals`); err != nil {
		t.Fatal(err)
	}
	if err := st.Upgrade(ctx); err != nil {
		t.Fatal(err)
	}
	if got := def(); len(fresh) == 0 || !slices.Equal(got, fresh) {
		t.Errorf("appeals after the upgrade %q, want what schema.sql makes, %q", got, fresh)
	}
}
