package store

import (
	"context"
	"encoding/hex"
	"slices"
	"testing"
	"time"
)

func TestCascade(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	r := archive()
	pkg := digestOf("package bytes")
	// The package holds eight files: four hostile on their own account; two
	// the scan calls benign that its report cites for a hostile finding, one
	// holding a hostile finding of its own and one not; a hostile one with a
	// platform vendor's signature; and one with nothing against it.
	member := func(name, class string, firesAt int) map[string]any {
		return map[string]any{
			"sha256": sum(name), "size": 300, "type": "javascript",
			"verdict": map[string]any{"outcome": "ok", "class": class, "fires_at": firesAt, "by": "floor"},
		}
	}
	r.reports = []string{
		`{"traits":[{"id":"a::root","crit":5,"from":[{"sha256":"` + sum("cited") + `"}]},` +
			`{"id":"a::tool","crit":5,"from":[{"sha256":"` + sum("tool") + `"},{"sha256":"` + sum("plain") + `"}]},` +
			`{"id":"a::note","crit":2,"from":[{"sha256":"` + sum("plain") + `"}]}]}`,
		`{"traits":[{"id":"c::steal","crit":5}]}`, `{"traits":[{"id":"t::inject","crit":4}]}`,
	}
	r.files = []map[string]any{
		r.files[0],
		member("worst", "hostile", 1), member("worse", "hostile", 2), member("bad-ish", "hostile", 3),
		member("fourth", "hostile", 4), member("cited", "benign", -1), member("plain", "benign", -1),
		member("tool", "benign", -1), member("signed", "hostile", 1),
	}
	r.files[5]["report"], r.files[7]["report"] = sum(r.reports[1]), sum(r.reports[2])
	r.files[0]["report"] = sum(r.reports[0])
	r.files[0]["contents"] = map[string]any{"children": []int{1, 2, 3, 4, 5, 6, 7, 8}, "paths": []string{"1", "2", "3", "4", "5", "6", "7", "8"}}
	delete(r.files[0], "refs")
	// The package's verdict names no member as the one that decided it.
	r.files[0]["verdict"] = map[string]any{"outcome": "ok", "class": "hostile", "fires_at": 12, "by": "floor"}
	r.header = `{"v":8,"scan":{"engine":"3.0.0","ruleset":"r1","level":25,"worker":"w1","at":"2026-11-12T15:00:00Z","ms":40},"files":9}`
	r.write(ctx, t, st)
	if _, err := st.pool.Exec(ctx, `INSERT INTO claims (sample_id, ident)
		SELECT id, '{"trust":"platform"}' FROM samples WHERE sha256 = $1`, digestOf("signed")); err != nil {
		t.Fatal(err)
	}

	labels := func(t *testing.T) map[string]string {
		t.Helper()
		got := map[string]string{}
		for _, name := range []string{"worst", "worse", "bad-ish", "fourth", "cited", "plain", "tool", "signed"} {
			l, err := st.LabelOf(ctx, digestOf(name))
			if err != nil {
				t.Fatal(err)
			}
			got[name] = l.Label
		}
		return got
	}
	set := func(t *testing.T, sha []byte, label string) {
		t.Helper()
		if ok, err := st.SetLabel(ctx, sha, Relabel{Label: label, Source: "triage"}); err != nil || !ok {
			t.Fatalf("set label: %v, %v", ok, err)
		}
	}
	check := func(t *testing.T, want map[string]string) {
		t.Helper()
		for name, label := range labels(t) {
			w := want[name]
			if w == "" {
				w = "unknown"
			}
			if label != w {
				t.Errorf("%s is %s, want %s", name, label, w)
			}
		}
	}

	set(t, pkg, "bad")
	// The cited file, which the findings rest on, goes first.
	check(t, map[string]string{"cited": "bad", "worst": "bad", "worse": "bad"})
	l, err := st.LabelOf(ctx, digestOf("worst"))
	if err != nil || l.LabelSource != "cascade:"+hex.EncodeToString(pkg) {
		t.Errorf("source %q, %v; want the archive named", l.LabelSource, err)
	}

	// A file judged on its own keeps its label, and a good archive does not
	// vouch for a file whose own scan says hostile: those it had condemned go
	// back to unknown.
	set(t, digestOf("worse"), "bad")
	set(t, pkg, "good")
	check(t, map[string]string{"worse": "bad", "cited": "good", "plain": "good", "tool": "good"})

	set(t, pkg, "unknown")
	check(t, map[string]string{"worse": "bad"})

	t.Run("judged files use up places", func(t *testing.T) {
		for _, name := range []string{"worst", "bad-ish"} {
			set(t, digestOf(name), "good")
		}
		set(t, digestOf("worse"), "good")
		set(t, pkg, "bad")
		// Two of the three places go to files already judged.
		check(t, map[string]string{"worst": "good", "worse": "good", "bad-ish": "good", "cited": "bad"})
		for _, name := range []string{"worst", "worse"} {
			if _, err := st.pool.Exec(ctx, `UPDATE verdicts SET class = 'benign' FROM samples s
				WHERE s.id = sample_id AND s.sha256 = $1`, digestOf(name)); err != nil {
				t.Fatal(err)
			}
		}
		set(t, pkg, "bad")
		check(t, map[string]string{"worst": "good", "worse": "good", "bad-ish": "good", "fourth": "bad", "cited": "bad"})
	})

	t.Run("backfill", func(t *testing.T) {
		if _, err := st.pool.Exec(ctx, `UPDATE samples SET label = 'unknown', label_source = NULL WHERE sha256 <> $1`, pkg); err != nil {
			t.Fatal(err)
		}
		if n, got, err := st.CascadeAll(ctx, time.Time{}, true); err != nil || n != 1 || got.Bad == 0 {
			t.Fatalf("dry run: %d archives, %+v, %v", n, got, err)
		}
		check(t, nil)
		if n, _, err := st.CascadeAll(ctx, time.Now().Add(time.Hour), false); err != nil || n != 0 {
			t.Fatalf("nothing touched since: %d archives, %v", n, err)
		}
		if _, _, err := st.CascadeAll(ctx, time.Time{}, false); err != nil {
			t.Fatal(err)
		}
		if labels(t)["cited"] != "bad" {
			t.Errorf("labels %v; want the cited file condemned", labels(t))
		}
	})

	t.Run("contents listed under a labelled archive", func(t *testing.T) {
		set(t, pkg, "good")
		r.header = `{"v":8,"scan":{"engine":"3.0.0","ruleset":"r1","level":25,"worker":"w1","at":"2026-11-13T15:00:00Z","ms":40},"files":10}`
		r.files = append(r.files, member("late", "benign", -1))
		r.files[0]["contents"] = map[string]any{"children": []int{1, 2, 3, 4, 5, 6, 7, 8, 9}, "paths": []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"}}
		r.write(ctx, t, st)
		if l, err := st.LabelOf(ctx, digestOf("late")); err != nil || l.Label != "good" {
			t.Errorf("late member %+v, %v; want good", l, err)
		}
		if got := labels(t)["worst"]; got == "good" {
			t.Error("a hostile file took the good label")
		}

		// Nor does what is inside a hostile file, listed beside it by path or
		// under it.
		r.header = `{"v":8,"scan":{"engine":"3.0.0","ruleset":"r1","level":25,"worker":"w1","at":"2026-11-14T15:00:00Z","ms":40},"files":11}`
		r.files = append(r.files, member("beside", "benign", -1))
		r.files[0]["contents"] = map[string]any{"children": []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, "paths": []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "1!!beside"}}
		r.write(ctx, t, st)
		if _, err := st.pool.Exec(ctx, `INSERT INTO contents (parent_id, listed_at, child_ids, paths)
			SELECT w.id, now(), ARRAY[p.id], ARRAY['under'] FROM samples w, samples p WHERE w.sha256 = $1 AND p.sha256 = $2`,
			digestOf("worse"), digestOf("plain")); err != nil {
			t.Fatal(err)
		}
		set(t, pkg, "good")
		got := labels(t)
		beside, err := st.LabelOf(ctx, digestOf("beside"))
		if err != nil || beside.Label == "good" || got["plain"] == "good" || got["cited"] != "good" {
			t.Errorf("beside %+v, %v, plain %s, cited %s; want only cited good", beside, err, got["plain"], got["cited"])
		}
	})
}

// A server defers the cascade: the write that calls for it returns at once and
// the contents follow.
func TestDeferCascades(t *testing.T) {
	st := open(t)
	r := archive()
	// Its one member benign, so a good label reaches it.
	r.files[1]["verdict"] = map[string]any{"outcome": "ok", "class": "benign", "fires_at": -1}
	delete(r.files[1], "floor")
	r.write(t.Context(), t, st)
	run := st.DeferCascades()
	if ok, err := st.SetLabel(t.Context(), digestOf("package bytes"), Relabel{Label: "good", Source: "triage"}); err != nil || !ok {
		t.Fatalf("set label: %v, %v", ok, err)
	}
	good := func() (n int) {
		if err := st.pool.QueryRow(t.Context(), `SELECT count(*) FROM samples WHERE label_source LIKE 'cascade:%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := good(); n != 0 {
		t.Fatalf("%d files labelled before the cascade ran", n)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { run(ctx); close(done) }()
	for deadline := time.Now().Add(10 * time.Second); good() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the deferred cascade labelled nothing")
		}
	}
	cancel()
	<-done
}

// A path nested under a hostile file's is inside it, at any depth; one that
// only starts with the same letters is not.
func TestTainted(t *testing.T) {
	inside := map[int64]listing{
		1: {ids: []int64{2, 3, 4, 5, 6}, paths: []string{"a", "a!!b", "x!!a!!b", "ab", "a!!b!!c"}},
		3: {ids: []int64{7}, paths: []string{"d"}},
	}
	got := tainted(inside, []int64{2})
	slices.Sort(got)
	if want := []int64{2, 3, 6, 7}; !slices.Equal(got, want) {
		t.Errorf("tainted %v, want %v", got, want)
	}
}
