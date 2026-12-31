package store

import (
	"slices"
	"testing"
)

func TestRepairUnnamedNPM(t *testing.T) {
	st, ctx := open(t), t.Context()
	a := Arrival{SHA256: digestOf("orphan"), Size: 100, Version: "1.0.2", Path: "pending/forager/javascript/npmjs.org/_/demo/demo-1.0.2.tgz"}
	ingest(ctx, t, st, QueueNew, a)
	rows, _, err := st.VersionCandidates(ctx, 0, 100)
	if err != nil || len(rows) != 1 || !rows[0].Unidentified {
		t.Fatalf("candidates %+v: %v", rows, err)
	}
	fix := VersionFix{ID: rows[0].ID, From: a.Version, To: a.Version, Name: "pkg:npm/demo", MissingName: true}
	for _, want := range []int64{1, 0} {
		n, err := st.SetVersions(ctx, []VersionFix{fix})
		if err != nil || n != want {
			t.Fatalf("changed %d, want %d: %v", n, want, err)
		}
		fix.Name = "pkg:npm/stale"
	}
	var name string
	if err := st.pool.QueryRow(ctx, "SELECT n.name FROM samples s JOIN names n ON n.id=s.name_id WHERE s.id=$1 AND s.provenance IS NULL", fix.ID).Scan(&name); err != nil || name != "pkg:npm/demo" {
		t.Fatalf("after repair: %q %v", name, err)
	}
}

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

// An OpenBSD package is a candidate whatever its version looks like, before and
// after its name is respelled, and folding the name keeps the file.
func TestRepairOpenBSDVersions(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	ingest(ctx, t, st, QueueNew,
		Arrival{SHA256: digestOf("zoem"), Size: 100, Version: "166", Path: "good/zoem-11_166.tgz", Name: "pkg:openbsd/zoem"},
		Arrival{SHA256: digestOf("curl"), Size: 100, Version: "8.10.1", Path: "good/curl-8.10.1.tgz", Name: "pkg:openbsd/curl"},
		Arrival{SHA256: digestOf("lodash"), Size: 100, Version: "4.17.21", Path: "pending/lodash-4.17.21.tgz", Name: "pkg:npm/lodash"},
	)
	// As forager named them, which ingest no longer writes.
	if _, err := st.pool.Exec(ctx, `UPDATE names SET name = 'pkg:openbsd/zoem-11_166' WHERE name = 'pkg:openbsd/zoem'`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pkg:openbsd/zoem-11_166", "pkg:openbsd/zoem"} {
		rows, _, err := st.VersionCandidates(ctx, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 2 || rows[0].PURL != name || rows[0].Version != "166" {
			t.Fatalf("candidates %+v, want zoem as %s, and curl", rows, name)
		}
		if _, err := st.Respell(ctx, []string{"openbsd"}, true); err != nil {
			t.Fatal(err)
		}
	}
	if got := column(t, st, `SELECT name FROM names WHERE name LIKE 'pkg:openbsd/%' ORDER BY name`); !slices.Equal(got, []string{"pkg:openbsd/curl", "pkg:openbsd/zoem"}) {
		t.Errorf("names after respell: %q", got)
	}
}

// A fix can move a file to its whole name: it then answers to claims on that
// package and no longer to claims on the one it was merged into.
func TestSetVersionsRenames(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	ingest(ctx, t, st, QueueNew,
		Arrival{SHA256: digestOf("ours"), Size: 100, Name: "pkg:clojars/ring-core", Version: "1.9.0", Path: "pending/ring-ring-core-1.9.0.jar"},
		Arrival{SHA256: digestOf("theirs"), Size: 100, Name: "pkg:clojars/ring-core", Version: "1.9.0", Path: "pending/evil-ring-core-1.9.0.jar"},
	)
	sight(ctx, t, st, "osv", "pkg:clojars/ring-core", "1.9.0")
	sight(ctx, t, st, "osv", "pkg:clojars/evil/ring-core", "1.9.0")
	rows, _, err := st.VersionCandidates(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var fixes []VersionFix
	for _, r := range rows {
		group := map[string]string{"pending/ring-ring-core-1.9.0.jar": "ring", "pending/evil-ring-core-1.9.0.jar": "evil"}[r.Path]
		fixes = append(fixes, VersionFix{ID: r.ID, From: r.Version, To: r.Version, Name: "pkg:clojars/" + group + "/ring-core"})
	}
	if n, err := st.SetVersions(ctx, fixes); err != nil || n != 2 {
		t.Fatalf("SetVersions = %d, %v; want 2 rows", n, err)
	}
	got := column(t, st, `SELECT n.name || ' ' || s.version || ' ' || s.cited FROM samples s JOIN names n ON n.id = s.name_id ORDER BY 1`)
	if want := []string{"pkg:clojars/evil/ring-core 1.9.0 true", "pkg:clojars/ring/ring-core 1.9.0 false"}; !slices.Equal(got, want) {
		t.Errorf("after the rename %q, want %q", got, want)
	}
}

// Respell writes the releases a claim covers as samples write a version, and
// the claim then names the file.
func TestRespellDecodesAffected(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	const name = "pkg:golang/github.com/gofrs/uuid"
	ingest(ctx, t, st, QueueNew, Arrival{SHA256: digestOf("uuid"), Size: 100, Name: name, Version: "v4.4.0+incompatible", Path: "pending/uuid.zip"})
	if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject, affected, first_seen) VALUES ('osv', $1, 'v4.4.0%2Bincompatible', now())`, name); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Respell(ctx, []string{"golang"}, true); err != nil {
		t.Fatal(err)
	}
	if got := column(t, st, `SELECT affected FROM sightings`); !slices.Equal(got, []string{"v4.4.0+incompatible"}) {
		t.Errorf("affected %q after respell", got)
	}
	if got := column(t, st, `SELECT cited::text FROM samples`); !slices.Equal(got, []string{"true"}) {
		t.Errorf("cited %q: the claim does not name the file", got)
	}
}

// A file kept under several names is read by one that states a version.
func TestVersionCandidatesPreferAVersionedName(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	a := Arrival{SHA256: digestOf("xpi"), Size: 100, Name: "pkg:firefox/grupo%40bb.com.br", Version: "1.0.1"}
	for _, path := range []string{"bad/datasets/crx/grupo@bb.com.br.xpi", "bad/foraged-quarantine/grupo@bb.com.br/cliente-1.0.6.xpi"} {
		a.Path = path
		ingest(ctx, t, st, QueueNew, a)
	}
	rows, _, err := st.VersionCandidates(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Path != a.Path {
		t.Errorf("candidates %+v, want the one file at %s", rows, a.Path)
	}
}
