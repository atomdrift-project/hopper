package store

import (
	"testing"
)

// A version a walker guessed wrong is found, corrected, and the claim naming
// the real release then cites the file; a stale fix changes nothing.
func TestRepairVersions(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	const name = "pkg:npm/abi-3.0"
	ingest(ctx, t, st, QueueNew,
		Arrival{
			SHA256: digestOf("glued"), Size: 100, Name: name, Version: "3.0-4.7.0",
			Path:       "pending/forager/javascript/npmjs.org/_/abi-3.0/abi-3.0-4.7.0.tgz",
			Provenance: []byte(`{"package":{"name":"abi-3.0"}}`),
		},
		Arrival{SHA256: digestOf("plain"), Size: 100, Name: "pkg:npm/lodash", Version: "4.17.21", Path: "pending/lodash-4.17.21.tgz"},
		Arrival{SHA256: digestOf("stale"), Size: 100, Name: "pkg:npm/other-2", Version: "2-1.0.0", Path: "pending/other-2-1.0.0.tgz"},
	)
	sight(ctx, t, st, "osv", name, "4.7.0")
	cited := func(bytes string) bool {
		t.Helper()
		var c bool
		if err := st.pool.QueryRow(ctx, `SELECT cited FROM samples WHERE sha256 = $1`, digestOf(bytes)).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if cited("glued") {
		t.Fatal("a claim on 4.7.0 cites a row stored as 3.0-4.7.0")
	}

	rows, last, err := st.VersionCandidates(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]VersionRow{}
	for _, r := range rows {
		got[r.Version] = r
	}
	glued, ok := got["3.0-4.7.0"]
	if !ok || len(rows) != 2 || last == 0 {
		t.Fatalf("candidates %+v (last %d), want the two versions holding a separator", rows, last)
	}
	if glued.Name != "abi-3.0" || glued.Label != "unknown" || glued.Path == "" {
		t.Errorf("glued row %+v: want its sidecar name, label and path", glued)
	}
	if more, next, err := st.VersionCandidates(ctx, last, 100); err != nil || len(more) != 0 || next != last {
		t.Errorf("past the end: %d rows, last %d (was %d), err %v", len(more), next, last, err)
	}

	n, err := st.SetVersions(ctx, []VersionFix{
		{ID: glued.ID, From: "3.0-4.7.0", To: "4.7.0"},
		{ID: got["2-1.0.0"].ID, From: "something else", To: "1.0.0"}, // read before another writer changed it
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("changed %d rows, want 1: a fix whose row moved on is skipped", n)
	}
	if !cited("glued") {
		t.Error("the corrected release is not cited by the claim that names it")
	}
	var stale string
	if err := st.pool.QueryRow(ctx, `SELECT version FROM samples WHERE sha256 = $1`, digestOf("stale")).Scan(&stale); err != nil {
		t.Fatal(err)
	}
	if stale != "2-1.0.0" {
		t.Errorf("stale fix wrote %q", stale)
	}
}
