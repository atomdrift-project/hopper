package store

import (
	"errors"
	"maps"
	"slices"
	"testing"
)

func TestMove(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	sha := digestOf("sample")
	world(ctx, t, st, with(base("sample", "unknown"), func(f *fixture) { f.path = "pending/a/sample" }), base("other", "unknown"))
	paths := func() []string {
		t.Helper()
		l, err := st.LabelOf(ctx, sha)
		if err != nil {
			t.Fatal(err)
		}
		return l.Paths
	}

	t.Run("prepare records the destination beside the source; finish retires the source", func(t *testing.T) {
		ok, err := st.PrepareMove(ctx, sha, "pending/a/sample", "bad/a/sample", &Relabel{Label: "bad", Source: "cyclotron:bad"}, "")
		if err != nil || !ok {
			t.Fatalf("prepare: %v, %v", ok, err)
		}
		got := paths()
		slices.Sort(got)
		if want := []string{"bad/a/sample", "pending/a/sample"}; !slices.Equal(got, want) {
			t.Errorf("after prepare %q, want %q", got, want)
		}
		if ok, err := st.FinishMove(ctx, sha, "pending/a/sample", "bad/a/sample"); err != nil || !ok {
			t.Fatalf("finish: %v, %v", ok, err)
		}
		if got := paths(); !slices.Equal(got, []string{"bad/a/sample"}) {
			t.Errorf("after finish %q", got)
		}
		l, err := st.LabelOf(ctx, sha)
		if err != nil || l.Label != "bad" || l.LabelSource != "cyclotron:bad" {
			t.Errorf("label %+v, %v", l, err)
		}
		var flagged bool
		var events int
		if err := st.pool.QueryRow(ctx, `SELECT sc.flagged, (SELECT count(*) FROM label_events WHERE sha256 = encode(s.sha256, 'hex')
				AND from_label = 'unknown' AND to_label = 'bad' AND reason = 'triage')
			FROM samples s JOIN scans sc ON sc.sample_id = s.id WHERE s.sha256 = $1`, sha).Scan(&flagged, &events); err != nil {
			t.Fatal(err)
		}
		if !flagged || events != 1 {
			t.Errorf("flagged %v, %d label events; want the scan flagged and the change recorded once", flagged, events)
		}
	})

	t.Run("a move retried after it finished finds the destination recorded", func(t *testing.T) {
		if ok, err := st.PrepareMove(ctx, sha, "pending/a/sample", "bad/a/sample", nil, ""); err != nil || !ok {
			t.Errorf("prepare again: %v, %v", ok, err)
		}
		if ok, err := st.FinishMove(ctx, sha, "pending/a/sample", "bad/a/sample"); err != nil || !ok {
			t.Errorf("finish again: %v, %v", ok, err)
		}
	})

	t.Run("neither end recorded", func(t *testing.T) {
		if ok, err := st.PrepareMove(ctx, sha, "nowhere/x", "elsewhere/x", nil, ""); err != nil || ok {
			t.Errorf("%v, %v; want false", ok, err)
		}
	})

	t.Run("a label other than the one expected stops the move", func(t *testing.T) {
		if _, err := st.PrepareMove(ctx, sha, "bad/a/sample", "good/a/sample", nil, "good"); !errors.Is(err, ErrLabelChanged) {
			t.Errorf("%v, want ErrLabelChanged", err)
		}
	})

	t.Run("a destination row naming other bytes is stale, and passes to the file moved there", func(t *testing.T) {
		// The mover has put these bytes at pool/other before preparing, so
		// the row naming "other" there is a leftover.
		if ok, err := st.PrepareMove(ctx, sha, "bad/a/sample", "pool/other", nil, ""); err != nil || !ok {
			t.Fatalf("prepare: %v, %v", ok, err)
		}
		got := paths()
		slices.Sort(got)
		if want := []string{"bad/a/sample", "pool/other"}; !slices.Equal(got, want) {
			t.Errorf("paths %q, want %q", got, want)
		}
		if l, err := st.LabelOf(ctx, digestOf("other")); err != nil || len(l.Paths) != 0 {
			t.Errorf("the displaced file still has %+v, %v; want no paths", l, err)
		}
		// Undo the move, so the subtests after this start where they did.
		if ok, err := st.FinishMove(ctx, sha, "pool/other", "bad/a/sample"); err != nil || !ok {
			t.Fatalf("finish: %v, %v", ok, err)
		}
		if got := paths(); !slices.Equal(got, []string{"bad/a/sample"}) {
			t.Errorf("paths %q after the undo", got)
		}
	})

	t.Run("donors are the file's other paths in the destination's pool", func(t *testing.T) {
		place(ctx, t, st, sha, "bad/b/sample")
		place(ctx, t, st, sha, "good/c/sample")
		got, err := st.Donors(ctx, sha, "bad", 10)
		if err != nil || !slices.Equal(got, []string{"bad/a/sample", "bad/b/sample"}) {
			t.Errorf("donors %q, %v", got, err)
		}
	})
}

func TestSetLabel(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	sha := digestOf("member")
	// created < 0 leaves the file without a path: a member read out of its holder.
	world(ctx, t, st, with(base("member", "good"), func(f *fixture) { f.created, f.labelSource = -hour, "harvest" }))
	if l, err := st.LabelOf(ctx, sha); err != nil || len(l.Paths) != 0 {
		t.Fatalf("fixture %+v, %v; want a file with no path", l, err)
	}

	ok, err := st.SetLabel(ctx, sha, Relabel{Label: "bad", Source: "triage"})
	if err != nil || !ok {
		t.Fatalf("set label: %v, %v", ok, err)
	}
	l, err := st.LabelOf(ctx, sha)
	if err != nil || l.Label != "bad" || l.LabelSource != "triage" || len(l.Paths) != 0 {
		t.Errorf("label %+v, %v; want bad by triage, still without a path", l, err)
	}
	var flagged bool
	var events int
	if err := st.pool.QueryRow(ctx, `SELECT sc.flagged, (SELECT count(*) FROM label_events WHERE sha256 = encode(s.sha256, 'hex')
			AND from_label = 'good' AND to_label = 'bad' AND reason = 'triage')
		FROM samples s JOIN scans sc ON sc.sample_id = s.id WHERE s.sha256 = $1`, sha).Scan(&flagged, &events); err != nil {
		t.Fatal(err)
	}
	if !flagged || events != 1 {
		t.Errorf("flagged %v, %d label events; want the scan flagged and the change recorded once", flagged, events)
	}

	t.Run("a new source for the same label records no event", func(t *testing.T) {
		if ok, err := st.SetLabel(ctx, sha, Relabel{Label: "bad", Source: "cyclotron:bad"}); err != nil || !ok {
			t.Fatalf("set label: %v, %v", ok, err)
		}
		var events int
		if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM label_events WHERE sha256 = $1`, hexOf(sha)).Scan(&events); err != nil {
			t.Fatal(err)
		}
		if l, err := st.LabelOf(ctx, sha); err != nil || l.LabelSource != "cyclotron:bad" || events != 1 {
			t.Errorf("label %+v, %v, %d label events; want the source changed and no new event", l, err, events)
		}
	})

	t.Run("an unknown file", func(t *testing.T) {
		if ok, err := st.SetLabel(ctx, digestOf("nobody"), Relabel{Label: "good", Source: "triage"}); err != nil || ok {
			t.Errorf("%v, %v; want false", ok, err)
		}
	})
}

func TestQueueSiblings(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	rel := func(bytes, label string) *fixture {
		return with(base(bytes, label), func(f *fixture) { f.pkg, f.version = "pkg:npm/evil", bytes })
	}
	world(ctx, t, st,
		rel("convicted", "bad"),
		with(rel("older sibling", "unknown"), func(f *fixture) { f.scanned = 2 * hour }),
		rel("good sibling", "good"),
		with(rel("same ruleset", "unknown"), func(f *fixture) { f.scanned = 2 * hour }),
		with(rel("never scanned", "unknown"), func(f *fixture) { f.scanned, f.atomscan = 0, "" }),
		base("unrelated", "unknown"),
	)
	if _, err := st.pool.Exec(ctx, `UPDATE scans SET ruleset = 'r2' WHERE sample_id = (SELECT id FROM samples WHERE sha256 = $1)`,
		digestOf("convicted")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE scans SET ruleset = 'r2' WHERE sample_id = (SELECT id FROM samples WHERE sha256 = $1)`,
		digestOf("same ruleset")); err != nil {
		t.Fatal(err)
	}
	n, err := st.QueueSiblings(ctx, digestOf("convicted"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Priority{hexOf(digestOf("older sibling")): QueueRepair, hexOf(digestOf("never scanned")): QueueRepair}
	if got := priorities(ctx, t, st); n != 2 || !maps.Equal(got, want) {
		t.Errorf("queued %d: %v, want %v", n, got, want)
	}
}

func TestReviewCopies(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	at := func(path string) func(*fixture) { return func(f *fixture) { f.path = path } }
	world(ctx, t, st,
		with(base("parked", "unknown"), at("review/a/parked")),
		with(base("lone", "unknown"), at("review/b/lone")),
		with(base("labelled", "good"), at("review/c/labelled")),
		with(base("astray", "good"), at("review/d/astray")),
		with(base("legacy", "unknown"), at("review/e/legacy")),
		with(base("broken", "unknown"), at("review/broken/f/broken")),
		with(base("elsewhere", "unknown"), at("pending/g/elsewhere")),
	)
	place(ctx, t, st, digestOf("parked"), "pending/a/parked")
	place(ctx, t, st, digestOf("labelled"), "good/foraged-promote/c/labelled")
	place(ctx, t, st, digestOf("astray"), "pending/d/astray") // good, but not in good/
	place(ctx, t, st, digestOf("legacy"), "unknown/e/legacy") // promoter never reads unknown/
	place(ctx, t, st, digestOf("broken"), "pending/f/broken")

	var got []ReviewCopy
	for after := ""; ; {
		page, err := st.ReviewCopies(ctx, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		got = append(got, page...)
		after = page[len(page)-1].Path
	}
	want := []ReviewCopy{
		{Path: "review/a/parked", SHA256: hexOf(digestOf("parked")), Label: "unknown", Keep: "pending/a/parked"},
		{Path: "review/b/lone", SHA256: hexOf(digestOf("lone")), Label: "unknown"},
		{Path: "review/c/labelled", SHA256: hexOf(digestOf("labelled")), Label: "good", Keep: "good/foraged-promote/c/labelled"},
		{Path: "review/d/astray", SHA256: hexOf(digestOf("astray")), Label: "good"},
		{Path: "review/e/legacy", SHA256: hexOf(digestOf("legacy")), Label: "unknown"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("review copies\n got %+v\nwant %+v", got, want)
	}
}
