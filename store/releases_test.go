package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

// releaseRows reads sample_releases as "name@version digest-prefix".
func releaseRows(t *testing.T, st *Store) []string {
	t.Helper()
	return column(t, st, `SELECT n.name || '@' || r.version || ' ' || left(encode(s.sha256, 'hex'), 8)
		FROM sample_releases r JOIN names n ON n.id = r.name_id JOIN samples s ON s.id = r.sample_id ORDER BY 1`)
}

func sidecarOf(purl string) []byte { return []byte(`{"package":{"purl":"` + purl + `"}}`) }

// The files two models share belong to both, whichever was seen first.
func TestIngestKeepsEveryClaimedRelease(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	tokenizer := digestOf("tokenizer.json")
	short := sum("tokenizer.json")[:8]
	at := func(path, name, version string, sidecar []byte) Arrival {
		return Arrival{SHA256: tokenizer, Size: 900, Path: path, Name: name, Version: version, Provenance: sidecar}
	}
	first := at("a/1/tokenizer.json", "pkg:huggingface/a/m", "1", sidecarOf("pkg:huggingface/a/m@1"))
	second := at("a/2/tokenizer.json", "pkg:huggingface/a/m", "2", sidecarOf("pkg:huggingface/a/m@2"))
	other := at("b/7/tokenizer.json", "pkg:huggingface/b/m", "7", sidecarOf("pkg:huggingface/b/m@7"))
	guessed := at("npm/tokenizer.json", "pkg:npm/tokenizer", "3", nil)
	versionless := at("c/tokenizer.json", "pkg:huggingface/c/m", "", sidecarOf("pkg:huggingface/c/m"))

	// Shown together: the first names the sample, the rest stand beside it.
	ingest(ctx, t, st, QueueNew, first, second, guessed, versionless)
	want := []string{"pkg:huggingface/a/m@2 " + short}
	if got := releaseRows(t, st); !slices.Equal(got, want) {
		t.Errorf("releases = %q, want %q", got, want)
	}
	// Shown later, and again.
	for range 2 {
		ingest(ctx, t, st, QueueNew, other, second, first)
	}
	want = append(want, "pkg:huggingface/b/m@7 "+short)
	if got := releaseRows(t, st); !slices.Equal(got, want) {
		t.Errorf("releases after another walk = %q, want %q", got, want)
	}
	if s, err := st.Sample(ctx, tokenizer); err != nil || s.Name != "pkg:huggingface/a/m" || s.Version != "1" {
		t.Errorf("sample's own release = %q %q (%v), want the first", s.Name, s.Version, err)
	}
}

// AddRelease is for a sidecar that arrives without the bytes.
func TestAddRelease(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	wheel := digestOf("wheel")
	ingest(ctx, t, st, QueueNew, Arrival{SHA256: wheel, Size: 900, Path: "wheel", Name: "pkg:pypi/real", Version: "1", Provenance: sidecarOf("pkg:pypi/real@1")})
	for _, a := range []struct {
		sha           []byte
		sidecar       []byte
		name, version string
	}{
		{wheel, sidecarOf("pkg:pypi/copy@1"), "pkg:pypi/copy@1", "1"},
		{wheel, sidecarOf("pkg:pypi/copy@1"), "pkg:pypi/copy", "1"}, // again
		{wheel, sidecarOf("pkg:pypi/real@1"), "pkg:pypi/real", "1"}, // its own
		{wheel, []byte(`{}`), "pkg:pypi/guess", "1"},
		{wheel, sidecarOf("pkg:pypi/any"), "pkg:pypi/any", ""},
		{digestOf("no such file"), sidecarOf("pkg:pypi/gone@1"), "pkg:pypi/gone", "1"},
	} {
		if err := st.AddRelease(ctx, a.sha, a.sidecar, a.name, a.version); err != nil {
			t.Fatalf("AddRelease(%s@%s) = %v", a.name, a.version, err)
		}
	}
	if got, want := releaseRows(t, st), []string{"pkg:pypi/copy@1 " + sum("wheel")[:8]}; !slices.Equal(got, want) {
		t.Errorf("releases = %q, want %q", got, want)
	}
}

// A release answers with its worst file even when that file was first seen in
// another release, and the answer is about the release asked for.
func TestByReleaseFindsSharedFiles(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	show := func(ctx context.Context, bytes, name, version string) {
		ingest(ctx, t, st, QueueNew, Arrival{
			SHA256: digestOf(bytes), Size: 100, Path: name + version + bytes,
			Name: name, Version: version, Provenance: sidecarOf(name + "@" + version),
		})
	}
	show(ctx, "stealer", "pkg:pypi/first", "1.0")
	show(ctx, "stealer", "pkg:pypi/copy", "2.0")
	show(ctx, "harmless", "pkg:pypi/copy", "2.0")
	for bytes, level := range map[string]int{"harmless": -1, "stealer": 12} {
		class := map[bool]string{true: "hostile", false: "benign"}[level > 0]
		r := &result{
			header: fmt.Sprintf(`{"v":8,"scan":{"engine":"3.0.0","ruleset":"r1","level":25,"worker":"w1","at":%q,"ms":40},"files":1}`,
				now.Format(time.RFC3339)),
			files: []map[string]any{{
				"sha256": sum(bytes), "size": 100, "type": "npm",
				"verdict": map[string]any{"outcome": "ok", "class": class, "fires_at": level},
			}},
		}
		r.write(ctx, t, st)
	}

	for _, name := range []string{"pkg:pypi/first 1.0", "pkg:pypi/copy 2.0"} {
		purl, version := name[:len(name)-4], name[len(name)-3:]
		r, err := st.ByRelease(ctx, purl, version)
		if err != nil {
			t.Fatalf("ByRelease(%s) = %v", name, err)
		}
		if !slices.Equal(r.SHA256, digestOf("stealer")) || r.Name != purl || r.Version != version {
			t.Errorf("ByRelease(%s) = %s %s, file %x; want the shared hostile file", name, r.Name, r.Version, r.SHA256)
		}
	}
	if _, err := st.ByRelease(ctx, "pkg:pypi/copy", "1.0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ByRelease of a release nothing is in = %v, want ErrNotFound", err)
	}
}

// Folding two spellings of a name folds the releases filed under them.
func TestRespellFoldsReleases(t *testing.T) {
	f := newRespellFixture(t)
	ctx := t.Context()
	if _, err := f.st.pool.Exec(ctx, `INSERT INTO sample_releases (name_id, version, sample_id) VALUES
		($1, '1', $3), ($2, '1', $3), ($1, '2', $3)`, f.twinMixed, f.twin, f.onNPM); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Respell(ctx, []string{"github"}, true); err != nil {
		t.Fatal(err)
	}
	short := sum("on npm")[:8]
	want := []string{"pkg:github/owner/repo@1 " + short, "pkg:github/owner/repo@2 " + short}
	if got := releaseRows(t, f.st); !slices.Equal(got, want) {
		t.Errorf("releases = %q, want %q", got, want)
	}
}

// Upgrade makes the table schema.sql makes.
func TestUpgradeAddsSampleReleases(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	const def = `SELECT string_agg(attname || ' ' || format_type(atttypid, atttypmod) || ' ' || attnotnull, ', ' ORDER BY attnum)
			|| pg_get_indexdef('sample_releases_pkey'::regclass) || (SELECT reloptions::text FROM pg_class WHERE oid = 'sample_releases'::regclass)
		FROM pg_attribute WHERE attrelid = 'sample_releases'::regclass AND attnum > 0`
	fresh := column(t, st, def)
	if _, err := st.pool.Exec(ctx, `DROP TABLE sample_releases`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := st.Upgrade(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := column(t, st, def); !slices.Equal(got, fresh) {
		t.Errorf("upgraded table = %q, want %q", got, fresh)
	}
}
