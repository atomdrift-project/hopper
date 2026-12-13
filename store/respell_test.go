package store

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// respellFixture holds names and claims stored before pkg:github folded case:
// a mixed spelling with a lowercase twin, one with none, two mixed spellings
// of one repository with no lowercase row, and an npm name, which never folds.
type respellFixture struct {
	st                                      *Store
	early, late                             time.Time
	twinMixed, twin, solo, pairA, pairB     int64 // names
	npm                                     int64
	onMixed, onTwin, onSolo, onPairB, onNPM int64 // samples
}

func newRespellFixture(t *testing.T) respellFixture {
	t.Helper()
	f := respellFixture{
		st:    open(t),
		early: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		late:  time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC),
	}
	ctx := t.Context()
	insert := func(sql string, args ...any) int64 {
		t.Helper()
		var id int64
		if err := f.st.pool.QueryRow(ctx, sql, args...).Scan(&id); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return id
	}
	name := func(n string) int64 { return insert(`INSERT INTO names (name) VALUES ($1) RETURNING id`, n) }
	sample := func(digest string, name int64) int64 {
		return insert(`INSERT INTO samples (sha256, name_id) VALUES ($1, $2) RETURNING id`, digestOf(digest), name)
	}
	f.twinMixed, f.twin = name("pkg:github/Owner/Repo"), name("pkg:github/owner/repo")
	f.solo = name("pkg:github/Solo/Only")
	f.pairA, f.pairB = name("pkg:github/A/B"), name("pkg:github/a/B")
	f.npm = name("pkg:npm/Left-Pad")
	f.onMixed, f.onTwin = sample("on mixed", f.twinMixed), sample("on twin", f.twin)
	f.onSolo, f.onPairB, f.onNPM = sample("on solo", f.solo), sample("on pair b", f.pairB), sample("on npm", f.npm)

	// The same ref under both spellings collides once folded; the twin's stands.
	if _, err := f.st.pool.Exec(ctx, `INSERT INTO refs (sample_id, name_id, version, kind, requested) VALUES
		($1, $2, '1.0', 'dependency', 'mixed'), ($1, $3, '1.0', 'dependency', 'twin'), ($4, $2, '2.0', 'dependency', '')`,
		f.onTwin, f.twinMixed, f.twin, f.onMixed); err != nil {
		t.Fatal(err)
	}
	// Written by SQL: AddSightings would respell them on the way in.
	if _, err := f.st.pool.Exec(ctx, `INSERT INTO sightings (source, subject, affected, first_seen, attempted_at, note) VALUES
		('osm', 'pkg:github/Owner/Repo', '', $1, $2, 'mixed'),
		('osm', 'pkg:github/owner/repo', '', $2, NULL, 'twin'),
		('osm', 'pkg:github/Solo/Only', '', $2, NULL, ''),
		('blog', 'pkg:npm/Left-Pad', '', $2, NULL, '')`, f.early, f.late); err != nil {
		t.Fatal(err)
	}
	return f
}

// column reads a query's single text column.
func column(t *testing.T, st *Store, sql string) []string {
	t.Helper()
	rows, err := st.pool.Query(t.Context(), sql)
	if err != nil {
		t.Fatal(err)
	}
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

// A look reports what would move and moves nothing.
func TestRespellLooks(t *testing.T) {
	f := newRespellFixture(t)
	look, err := f.st.Respell(t.Context(), []string{"github"}, false)
	if err != nil {
		t.Fatal(err)
	}
	wantNames := []NameRespelling{
		{ID: f.twinMixed, From: "pkg:github/Owner/Repo", To: "pkg:github/owner/repo", Into: f.twin},
		{ID: f.solo, From: "pkg:github/Solo/Only", To: "pkg:github/solo/only"},
		{ID: f.pairA, From: "pkg:github/A/B", To: "pkg:github/a/b"},
		{ID: f.pairB, From: "pkg:github/a/B", To: "pkg:github/a/b", Into: f.pairA},
	}
	if !slices.Equal(look.Names, wantNames) {
		t.Errorf("names = %+v\nwant %+v", look.Names, wantNames)
	}
	wantSightings := []SightingRespelling{
		{Key: SightingKey{Source: "osm", Subject: "pkg:github/Owner/Repo"}, To: "pkg:github/owner/repo", Merge: true},
		{Key: SightingKey{Source: "osm", Subject: "pkg:github/Solo/Only"}, To: "pkg:github/solo/only"},
	}
	if !slices.Equal(look.Sightings, wantSightings) {
		t.Errorf("sightings = %+v\nwant %+v", look.Sightings, wantSightings)
	}
	if look.Samples != 2 || look.Refs != 2 {
		t.Errorf("would move %d samples, %d refs; want 2, 2", look.Samples, look.Refs)
	}
	if got := column(t, f.st, `SELECT name FROM names WHERE name <> lower(name) ORDER BY name`); len(got) != 5 {
		t.Errorf("a look changed names: mixed-case names now %q", got)
	}
}

// Names are renamed where the spelling is free and folded where it is taken,
// their samples and refs moving with them.
func TestRespellFoldsNames(t *testing.T) {
	f := newRespellFixture(t)
	got, err := f.st.Respell(t.Context(), []string{"github"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Samples != 2 || got.Refs != 1 {
		t.Errorf("moved %d samples, %d refs; want 2, 1 (one ref already stood)", got.Samples, got.Refs)
	}
	names := column(t, f.st, `SELECT id::text || ' ' || name FROM names ORDER BY id`)
	want := []string{
		fmt.Sprint(f.twin, " pkg:github/owner/repo"), fmt.Sprint(f.solo, " pkg:github/solo/only"),
		fmt.Sprint(f.pairA, " pkg:github/a/b"), fmt.Sprint(f.npm, " pkg:npm/Left-Pad"),
	}
	if !slices.Equal(names, want) {
		t.Errorf("names = %q, want %q", names, want)
	}
	samples := column(t, f.st, `SELECT id::text || ' ' || name_id::text FROM samples ORDER BY id`)
	want = []string{
		fmt.Sprint(f.onMixed, " ", f.twin), fmt.Sprint(f.onTwin, " ", f.twin), fmt.Sprint(f.onSolo, " ", f.solo),
		fmt.Sprint(f.onPairB, " ", f.pairA), fmt.Sprint(f.onNPM, " ", f.npm),
	}
	if !slices.Equal(samples, want) {
		t.Errorf("samples = %q, want %q", samples, want)
	}
	refs := column(t, f.st, `SELECT sample_id::text || ' ' || name_id::text || ' ' || version || ' ' || requested
		FROM refs ORDER BY sample_id, version`)
	want = []string{fmt.Sprint(f.onMixed, " ", f.twin, " 2.0 "), fmt.Sprint(f.onTwin, " ", f.twin, " 1.0 twin")}
	if !slices.Equal(refs, want) {
		t.Errorf("refs = %q, want %q", refs, want)
	}
}

// Claims are re-keyed, or merged into the row already keyed the new way, and
// the files they now meet are cited. A second run finds nothing.
func TestRespellMergesClaims(t *testing.T) {
	f := newRespellFixture(t)
	ctx := t.Context()
	if _, err := f.st.Respell(ctx, []string{"github"}, true); err != nil {
		t.Fatal(err)
	}
	ledger := column(t, f.st, `SELECT subject || ' ' || note || ' ' || first_seen::text || ' ' || coalesce(attempted_at::text, '-')
		FROM sightings WHERE source = 'osm' ORDER BY subject`)
	var early, late string
	if err := f.st.pool.QueryRow(ctx, `SELECT $1::timestamptz::text, $2::timestamptz::text`, f.early, f.late).Scan(&early, &late); err != nil {
		t.Fatal(err)
	}
	// The merged claim keeps the twin's own note and takes the mixed row's
	// earlier first_seen and its attempt.
	want := []string{"pkg:github/owner/repo twin " + early + " " + late, "pkg:github/solo/only  " + late + " -"}
	if !slices.Equal(ledger, want) {
		t.Errorf("osm ledger = %q\nwant %q", ledger, want)
	}
	cited := column(t, f.st, `SELECT id::text FROM samples WHERE cited ORDER BY id`)
	want = []string{fmt.Sprint(f.onMixed), fmt.Sprint(f.onTwin), fmt.Sprint(f.onSolo)}
	if !slices.Equal(cited, want) {
		t.Errorf("cited samples = %q, want %q", cited, want)
	}
	again, err := f.st.Respell(ctx, []string{"github", "npm"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Names)+len(again.Sightings) != 0 {
		t.Errorf("a second run still finds %+v", again)
	}
}

func TestRespellRefusesBadTypes(t *testing.T) {
	for _, types := range [][]string{nil, {""}, {"git%"}, {"GitHub"}, {"a_b"}} {
		if _, err := typePatterns(types); err == nil {
			t.Errorf("typePatterns(%q) accepted", types)
		}
	}
	if got, err := typePatterns([]string{"github", "vscode-extension"}); err != nil ||
		!slices.Equal(got, []string{"pkg:github/%", "pkg:vscode-extension/%"}) {
		t.Errorf("typePatterns = %q, %v", got, err)
	}
}
