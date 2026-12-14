package store

import (
	"testing"
)

// A ruled upload whose feed is its package type gets back what its sidecar
// claims, or none; a feed the sidecar really claims, a feed that is not the
// type, and a location outside the prefix are left alone. A look changes
// nothing, and paging resumes where it stopped.
func TestRestoreUploadFeeds(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	const tree = "good/foraged-promote/scan/pkg/"
	for _, a := range []struct{ bytes, path, feed, prov string }{
		{"bare", tree + "cargo/a/0.1.0/a-0.1.0.crate", "cargo", `{"package":{"purl":"pkg:cargo/a@0.1.0"}}`},
		{"claims other", tree + "npm/b/1.0.0/b-1.0.0.tgz", "npm", `{"package":{"purl":"pkg:npm/b@1.0.0","feed":"aikido"}}`},
		{"claims type", tree + "npm/c/1.0.0/c-1.0.0.tgz", "npm", `{"package":{"purl":"pkg:npm/c@1.0.0","feed":"npm"}}`},
		{"real feed", tree + "npm/d/1.0.0/d-1.0.0.tgz", "scan", `{"package":{"purl":"pkg:npm/d@1.0.0"}}`},
		{"elsewhere", "pending/scan/pkg/npm/e/1.0.0/e-1.0.0.tgz", "npm", `{"package":{"purl":"pkg:npm/e@1.0.0"}}`},
		{"no provenance", tree + "gem/f/1.0.0/f-1.0.0.gem", "gem", ""},
	} {
		arrival := Arrival{SHA256: digestOf(a.bytes), Size: 100, Path: a.path, Feed: a.feed}
		if a.prov != "" {
			arrival.Provenance = []byte(a.prov)
		}
		ingest(ctx, t, st, QueueNew, arrival)
	}
	feeds := func() map[string]string {
		t.Helper()
		rows, err := st.pool.Query(ctx, `SELECT path, coalesce(feed, '') FROM locations`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		got := map[string]string{}
		for rows.Next() {
			var p, f string
			if err := rows.Scan(&p, &f); err != nil {
				t.Fatal(err)
			}
			got[p] = f
		}
		return got
	}
	before := feeds()

	run := func(apply bool) int64 {
		t.Helper()
		var total int64
		last := ""
		for pages := 0; ; pages++ {
			next, found, err := st.RestoreUploadFeeds(ctx, tree, last, 2, apply)
			if err != nil {
				t.Fatal(err)
			}
			if next == last {
				if pages != 3 {
					t.Errorf("%d pages of 2 for 5 paths, want 3", pages)
				}
				return total
			}
			last, total = next, total+found
		}
	}
	if n := run(false); n != 3 {
		t.Errorf("look found %d, want 3", n)
	}
	if got := feeds(); len(got) != len(before) || got[tree+"cargo/a/0.1.0/a-0.1.0.crate"] != "cargo" {
		t.Fatalf("a look changed feeds: %v", got)
	}
	if n := run(true); n != 3 {
		t.Errorf("apply changed %d, want 3", n)
	}
	want := map[string]string{
		tree + "cargo/a/0.1.0/a-0.1.0.crate":       "",
		tree + "npm/b/1.0.0/b-1.0.0.tgz":           "aikido",
		tree + "npm/c/1.0.0/c-1.0.0.tgz":           "npm",
		tree + "npm/d/1.0.0/d-1.0.0.tgz":           "scan",
		"pending/scan/pkg/npm/e/1.0.0/e-1.0.0.tgz": "npm",
		tree + "gem/f/1.0.0/f-1.0.0.gem":           "",
	}
	got := feeds()
	for p, f := range want {
		if got[p] != f {
			t.Errorf("feed of %s = %q, want %q", p, got[p], f)
		}
	}
	if n := run(true); n != 0 {
		t.Errorf("a second apply changed %d, want 0", n)
	}
	if _, _, err := st.RestoreUploadFeeds(ctx, "good/foraged-promote/scan/pkg", "", 2, false); err == nil {
		t.Error("a prefix without its final / was accepted")
	}
}
