package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestRelabelServes(t *testing.T) {
	for _, tc := range []struct {
		from, fromSource, to, toSource string
		want                           bool
	}{
		{"unknown", "", "bad", "cyclotron:bad", true},
		{"good", "cyclotron:popular", "bad", "triage", true},
		{"bad", "triage", "good", "triage", true},
		{"good", "promoter", "bad", "conflict", true}, // a conflict is no review: the ruling is withdrawn
		{"bad", "triage", "inconclusive", "triage", true},
		{"unknown", "", "dual-use", "triage", true},
		{"sighted", "harvest", "bad", "triage", true},
		// Newly reviewed good, from no review: left to expire, unless a pool
		// had called it bad.
		{"unknown", "", "good", "cyclotron:popular", false},
		{"sighted", "", "good", "triage", false},
		{"inconclusive", "triage", "good", "triage", false},
		{"good", "harvest", "good", "promoter", false},
		{"bad", "harvest", "good", "cyclotron:popular", true},
		{"bad", "conflict", "good", "triage", true},
		{"bad", "cyclotron:bad/best_guess", "good", "triage", true},
		// Nothing a lookup serves changes.
		{"unknown", "", "sighted", "harvest", false},
		{"unknown", "", "bad", "pool", false},
		{"good", "pool", "bad", "conflict", false},
		{"bad", "cyclotron:bad/best_guess", "good", "pool", false},
		{"unknown", "", "inconclusive", "triage", false},
		{"bad", "triage", "bad", "cyclotron:bad", false},
	} {
		if got := relabelServes(tc.from, tc.fromSource, tc.to, tc.toSource); got != tc.want {
			t.Errorf("%s (%s) -> %s (%s): %v, want %v", tc.from, tc.fromSource, tc.to, tc.toSource, got, tc.want)
		}
	}
}

// announced collects what OnChange is told, as "why bytes purl" lines, where
// bytes is the name digestOf was given.
type announced struct {
	mu    sync.Mutex
	names map[string]string // hex digest to the name it was made from
	got   []string
}

func listen(st *Store, names ...string) *announced {
	a := &announced{names: map[string]string{}}
	for _, n := range names {
		a.names[hex.EncodeToString(digestOf(n))] = n
	}
	st.OnChange(func(_ context.Context, changes []Change) {
		a.mu.Lock()
		defer a.mu.Unlock()
		for _, c := range changes {
			name, ok := a.names[hex.EncodeToString(c.SHA256)]
			if !ok {
				name = hex.EncodeToString(c.SHA256)
			}
			a.got = append(a.got, strings.TrimSpace(c.Why+" "+name+" "+c.PURL))
		}
	})
	return a
}

// take returns what has been announced since the last take.
func (a *announced) take() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	got := a.got
	a.got = nil
	slices.Sort(got)
	return got
}

func TestRelabelsAnnounced(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	world(ctx, t, st,
		with(base("convicted", "unknown"), func(f *fixture) {
			f.path, f.pkg, f.version = "pending/convicted", "pkg:npm/convicted", "1.0.0"
		}),
		with(base("cleared", "unknown"), func(f *fixture) { f.path = "pending/cleared" }),
		with(base("disputed", "unknown"), func(f *fixture) { f.path = "pending/disputed" }),
		with(base("acquitted", "bad"), func(f *fixture) { f.path, f.labelSource = "pending/acquitted", "harvest" }),
	)
	a := listen(st, "convicted", "cleared", "disputed", "acquitted")
	move := func(name, to string, r *Relabel) {
		t.Helper()
		if ok, err := st.PrepareMove(ctx, digestOf(name), "pending/"+name, to+"/"+name, r, ""); err != nil || !ok {
			t.Fatalf("prepare %s: %v, %v", name, ok, err)
		}
	}

	t.Run("a ruling of bad is announced, with its release", func(t *testing.T) {
		move("convicted", "bad", &Relabel{Label: "bad", Source: "cyclotron:bad"})
		if got, want := a.take(), []string{"label convicted pkg:npm/convicted@1.0.0"}; !slices.Equal(got, want) {
			t.Errorf("announced %q, want %q", got, want)
		}
	})

	t.Run("an unknown file cleared is not", func(t *testing.T) {
		move("cleared", "good", &Relabel{Label: "good", Source: "cyclotron:popular"})
		move("disputed", "good", &Relabel{Label: "good", Source: "promoter"})
		if got := a.take(); len(got) != 0 {
			t.Errorf("announced %q, want nothing", got)
		}
	})

	t.Run("a file a pool called bad, cleared, is announced", func(t *testing.T) {
		move("acquitted", "good", &Relabel{Label: "good", Source: "cyclotron:popular"})
		if got, want := a.take(), []string{"label acquitted"}; !slices.Equal(got, want) {
			t.Errorf("announced %q, want %q", got, want)
		}
	})

	t.Run("a pool that disputes a ruling withdraws it, and that is announced", func(t *testing.T) {
		ingest(ctx, t, st, QueueNew, Arrival{
			SHA256: digestOf("disputed"), Size: 4000, Path: "bad/disputed",
			Label: "bad", LabelSource: "pool",
		})
		if l, err := st.LabelOf(ctx, digestOf("disputed")); err != nil || l.Label != "bad" || l.LabelSource != "conflict" {
			t.Fatalf("label %+v, %v; want bad conflict", l, err)
		}
		if got, want := a.take(), []string{"label disputed"}; !slices.Equal(got, want) {
			t.Errorf("announced %q, want %q", got, want)
		}
	})

	t.Run("a move that keeps the label is not", func(t *testing.T) {
		if ok, err := st.PrepareMove(ctx, digestOf("convicted"), "bad/convicted", "bad/elsewhere", nil, ""); err != nil || !ok {
			t.Fatalf("prepare: %v, %v", ok, err)
		}
		if got := a.take(); len(got) != 0 {
			t.Errorf("announced %q, want nothing", got)
		}
	})
}

// A reviewed file the walk finds in another pool takes that pool's label
// under the review's source, so what a lookup serves changes.
func TestReconcileRelabelAnnounced(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	world(ctx, t, st,
		with(base("moved", "good"), func(f *fixture) { f.path, f.labelSource = "good/moved", "cyclotron:popular" }),
		with(base("pooled", "good"), func(f *fixture) { f.path, f.labelSource = "good/pooled", "pool" }),
		with(base("stays", "good"), func(f *fixture) { f.path, f.labelSource = "good/stays", "triage" }),
	)
	a := listen(st, "moved", "pooled", "stays")
	started := walk(ctx, t, st, map[string]string{"bad/moved": "moved", "bad/pooled": "pooled", "good/stays": "stays"})
	if _, err := st.Reconcile(ctx, started, func(string) bool { return false }, true); err != nil {
		t.Fatal(err)
	}
	if got, want := a.take(), []string{"label moved"}; !slices.Equal(got, want) {
		t.Errorf("announced %q, want %q", got, want)
	}
}

func TestVerdictChangeAnnounced(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	a := listen(st, "package bytes", "script bytes")
	r := archive()

	r.write(ctx, t, st)
	if got := a.take(); len(got) != 0 {
		t.Errorf("first scan announced %q: nothing was cached about files never scanned", got)
	}

	r.header = strings.NewReplacer(`"ruleset":"r1"`, `"ruleset":"r2"`, "T15:00:00Z", "T16:00:00Z").Replace(r.header)
	r.write(ctx, t, st)
	if got := a.take(); len(got) != 0 {
		t.Errorf("a rescan that agrees announced %q", got)
	}

	r.header = strings.NewReplacer(`"ruleset":"r2"`, `"ruleset":"r3"`, "T16:00:00Z", "T17:00:00Z").Replace(r.header)
	r.files[0]["verdict"] = map[string]any{"outcome": "ok", "class": "benign", "fires_at": -1, "by": "ml"}
	r.files[0]["floor"] = map[string]any{"class": "benign", "fires_at": -1}
	r.write(ctx, t, st)
	if got, want := a.take(), []string{"verdict package bytes"}; !slices.Equal(got, want) {
		t.Errorf("a rescan that clears the artifact announced %q, want %q", got, want)
	}
	if rec, err := st.BySHA256(ctx, digestOf("package bytes")); err != nil || rec.Class != "benign" {
		t.Errorf("record %+v, %v; want benign", rec, err)
	}
}

func TestPolicyOnlyUploadInvalidatesRootAndMember(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	r := archive()
	r.header = strings.Replace(r.header, `"level":25`, `"cutoff":3000`, 1)
	r.write(ctx, t, st)
	a := listen(st, "package bytes", "script bytes")
	r.header = strings.NewReplacer(`"cutoff":3000`, `"cutoff":0`, "T15:00:00Z", "T16:00:00Z").Replace(r.header)
	r.write(ctx, t, st)
	if got, want := a.take(), []string{"verdict package bytes", "verdict script bytes"}; !slices.Equal(got, want) {
		t.Fatalf("announced %q, want %q", got, want)
	}
	for _, name := range []string{"package bytes", "script bytes"} {
		rec, err := st.BySHA256(ctx, digestOf(name))
		if err != nil || rec.DefaultFPR == nil || *rec.DefaultFPR != 0 || rec.FiresAt == nil || *rec.FiresAt != 12 {
			t.Fatalf("%s lookup = %+v, %v", name, rec, err)
		}
	}
	r.header = strings.Replace(r.header, "T16:00:00Z", "T17:00:00Z", 1)
	r.write(ctx, t, st)
	if got := a.take(); len(got) != 0 {
		t.Fatalf("unchanged policy announced %q", got)
	}
}

// A rescan of the corpus under new rules rewrites most verdicts without
// changing the severity any lookup is served. None of that is announced:
// each announcement costs beamline a zone purge, and on 2026-12-09 these
// rewrites queued some 170 flushes a second, crowding out the reviews.
func TestRescanThatKeepsSeverityAnnouncesNothing(t *testing.T) {
	rescan := func(r *result, n int) {
		r.header = strings.NewReplacer(
			`"ruleset":"r`+strconv.Itoa(n-1)+`"`, `"ruleset":"r`+strconv.Itoa(n)+`"`,
			"T"+strconv.Itoa(13+n)+":00:00Z", "T"+strconv.Itoa(14+n)+":00:00Z").Replace(r.header)
	}
	for _, tc := range []struct {
		name   string
		before func(*result)
		stored string // SQL run on the stored verdicts before the rescan
		after  func(*testing.T, *result)
	}{
		{
			name: "a level that moves inside its band",
			after: func(t *testing.T, r *result) {
				t.Helper()
				setLevel(t, r, 20)
			},
		},
		{
			name: "another juror reaching the same class",
			after: func(t *testing.T, r *result) {
				t.Helper()
				opinion(t, r.files[1], "verdict")["by"] = "ml"
			},
		},
		{
			name: "a legacy verdict given the default cutoff",
			after: func(_ *testing.T, r *result) {
				r.header = strings.Replace(r.header, `"level":25`, `"cutoff":25`, 1)
			},
		},
		{
			name:   "a cutoff stored under its earlier spelling",
			before: func(r *result) { r.header = strings.Replace(r.header, `"level":25`, `"cutoff":3000`, 1) },
			stored: `UPDATE verdicts SET summary = (summary - 'cutoff') || '{"default_fpr": 3000}' WHERE summary ? 'cutoff'`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := open(t)
			ctx := t.Context()
			r := archive()
			if tc.before != nil {
				tc.before(r)
			}
			r.write(ctx, t, st)
			if tc.stored != "" {
				if _, err := st.pool.Exec(ctx, tc.stored); err != nil {
					t.Fatal(err)
				}
			}
			a := listen(st, "package bytes", "script bytes")
			rescan(r, 2)
			if tc.after != nil {
				tc.after(t, r)
			}
			if stats := r.write(ctx, t, st); stats.Verdicts == 0 && tc.after != nil {
				t.Fatalf("the rescan rewrote no verdict, so it tests nothing: %+v", stats)
			}
			if got := a.take(); len(got) != 0 {
				t.Errorf("announced %q, want nothing", got)
			}
		})
	}
}

// opinion is the opinion key of a result file, as a map to change.
func opinion(t *testing.T, file map[string]any, key string) map[string]any {
	t.Helper()
	m, ok := file[key].(map[string]any)
	if !ok {
		t.Fatalf("file has no %s opinion: %v", key, file)
	}
	return m
}

// setLevel gives both files of an archive() result the level fires_at.
func setLevel(t *testing.T, r *result, fires int) {
	t.Helper()
	for _, f := range r.files {
		opinion(t, f, "verdict")["fires_at"] = fires
		opinion(t, f, "floor")["fires_at"] = fires
	}
}

// A member whose own lookup is now served another severity is announced
// with the artifact, and each says what it was served before and after.
func TestSeverityChangeAnnouncedWithFromAndTo(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	r := archive()
	r.write(ctx, t, st)
	var got []Change
	st.OnChange(func(_ context.Context, changes []Change) { got = append(got, changes...) })

	// Level 600 at the default cutoff of 25 is past hostile and inside the
	// suspicious band, which reaches 32 times the cutoff (800).
	r.header = strings.NewReplacer(`"ruleset":"r1"`, `"ruleset":"r2"`, "T15:00:00Z", "T16:00:00Z").Replace(r.header)
	setLevel(t, r, 600)
	for _, f := range r.files {
		opinion(t, f, "verdict")["class"] = "suspicious"
		opinion(t, f, "floor")["class"] = "suspicious"
	}
	r.write(ctx, t, st)
	want := map[string]bool{"package bytes": true, "script bytes": true}
	for _, c := range got {
		name := ""
		for n := range want {
			if bytes.Equal(c.SHA256, digestOf(n)) {
				name = n
			}
		}
		if name == "" || c.Why != "verdict" || c.From != "hostile" || c.To != "suspicious" {
			t.Errorf("announced %+v (%s), want a verdict change from hostile to suspicious", c, name)
		}
		delete(want, name)
	}
	if len(want) != 0 {
		t.Errorf("not announced: %v", want)
	}
}

// A review's announcement says which review a lookup served before and after.
func TestLabelChangeAnnouncedWithFromAndTo(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	world(ctx, t, st, with(base("convicted", "unknown"), func(f *fixture) { f.path = "pending/convicted" }))
	var got []Change
	st.OnChange(func(_ context.Context, changes []Change) { got = append(got, changes...) })
	if ok, err := st.SetLabel(ctx, digestOf("convicted"), Relabel{Label: "bad", Source: "cyclotron:fallout"}); err != nil || !ok {
		t.Fatalf("set label: %v, %v", ok, err)
	}
	if len(got) != 1 || got[0].Why != "label" || got[0].From != "none" || got[0].To != "bad" {
		t.Errorf("announced %+v, want one label change from none to bad", got)
	}
}
