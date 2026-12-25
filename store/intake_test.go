package store

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

// The routes producers and drains ask (held, provenance, the hot pool,
// popularity, ancestry) answer from the verdict tables.
func TestIntake(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	archive().write(ctx, t, st) // package bytes holds script bytes
	pkg, script, nowhere := digestOf("package bytes"), digestOf("script bytes"), digestOf("nowhere")

	held, err := st.Held(ctx, [][]byte{pkg, script, nowhere})
	if err != nil || len(held) != 0 {
		t.Fatalf("held before any path: %x, %v; want none: a row alone is no bytes", held, err)
	}
	ingest(ctx, t, st, QueueNew,
		Arrival{SHA256: pkg, Size: 4000, Path: "incoming/pkg.tgz"},
		Arrival{SHA256: digestOf("good bytes"), Size: 10, Path: "incoming/good", Label: "good"})
	held, err = st.Held(ctx, [][]byte{pkg, script, nowhere})
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 2 || bytes.Equal(held[0], nowhere) || bytes.Equal(held[1], nowhere) {
		t.Errorf("held %x, want the package (its path) and the script (inside it)", held)
	}

	if prov, err := st.Provenance(ctx, pkg); err != nil || prov != nil {
		t.Errorf("provenance %s, %v; want none", prov, err)
	}
	if _, err := st.Provenance(ctx, nowhere); !errors.Is(err, ErrNotFound) {
		t.Errorf("provenance of an unknown file: %v, want ErrNotFound", err)
	}
	ok, err := st.SetProvenance(ctx, pkg, []byte(`{"registry":{"downloads":3}}`), "pkg:npm/left-pad@1.3.0", "1.3.0", "https://example.test/left-pad-1.3.0.tgz")
	if err != nil || !ok {
		t.Fatalf("set provenance: %v, %v", ok, err)
	}
	if prov, err := st.Provenance(ctx, pkg); err != nil || string(prov) != `{"registry": {"downloads": 3}}` {
		t.Errorf("provenance %s, %v", prov, err)
	}
	s, err := st.Sample(ctx, pkg)
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "pkg:npm/left-pad" || s.Version != "1.3.0" || s.URL != "https://example.test/left-pad-1.3.0.tgz" {
		t.Errorf("release %q %q url=%q, want the first sidecar's", s.Name, s.Version, s.URL)
	}
	if ok, err := st.SetProvenance(ctx, pkg, []byte(`{}`), "pkg:npm/other", "9", "https://other.test/other.tgz"); err != nil || !ok {
		t.Fatalf("refresh: %v, %v", ok, err)
	}
	if s, err = st.Sample(ctx, pkg); err != nil || s.Name != "pkg:npm/left-pad" || s.Version != "1.3.0" || s.URL != "https://example.test/left-pad-1.3.0.tgz" {
		t.Errorf("release after a refresh %q %q url=%q (%v), want the first sidecar's kept", s.Name, s.Version, s.URL, err)
	}
	// A sidecar that names no package URL leaves the release a guess; the first
	// that names one settles it, and the next does not.
	good := digestOf("good bytes")
	for _, c := range []struct{ sidecar, name, want string }{
		{`{"fetch":{}}`, "pkg:npm/%40std/path", "pkg:npm/%40std/path"},
		{`{"package":{"purl":"pkg:jsr/%40std/path@2.0.0"}}`, "pkg:jsr/%40std/path", "pkg:jsr/%40std/path"},
		{`{"package":{"purl":"pkg:npm/other@2.0.0"}}`, "pkg:npm/other", "pkg:jsr/%40std/path"},
	} {
		if ok, err := st.SetProvenance(ctx, good, []byte(c.sidecar), c.name, "2.0.0", ""); err != nil || !ok {
			t.Fatalf("set provenance %s: %v, %v", c.sidecar, ok, err)
		}
		if s, err := st.Sample(ctx, good); err != nil || s.Name != c.want || s.Version != "2.0.0" {
			t.Errorf("release after %s: %q %q (%v), want %q", c.sidecar, s.Name, s.Version, err, c.want)
		}
	}
	if ok, err := st.SetProvenance(ctx, nowhere, []byte(`{}`), "", "", ""); err != nil || ok {
		t.Errorf("set provenance of an unknown file: %v, %v; want false", ok, err)
	}

	later := time.Now().Add(time.Hour)
	unknown, err := st.Incoming(ctx, IncomingQuery{Before: later, Unknown: true, Limit: 10})
	if err != nil || len(unknown) != 1 || unknown[0].Path != "incoming/pkg.tgz" || unknown[0].Label != "unknown" {
		t.Errorf("unknown half %+v, %v", unknown, err)
	}
	classified, err := st.Incoming(ctx, IncomingQuery{Before: later, Limit: 10})
	if err != nil || len(classified) != 1 || classified[0].Path != "incoming/good" || classified[0].Label != "good" {
		t.Errorf("classified half %+v, %v", classified, err)
	}
	rest, err := st.Incoming(ctx, IncomingQuery{Before: later, Limit: 10, AfterSeen: classified[0].SeenAt, AfterPath: classified[0].Path})
	if err != nil || len(rest) != 0 {
		t.Errorf("after the last row: %+v, %v; want none", rest, err)
	}
	if early, err := st.Incoming(ctx, IncomingQuery{Before: time.Now().Add(-time.Hour), Unknown: true, Limit: 10}); err != nil || len(early) != 0 {
		t.Errorf("within the grace period: %+v, %v; want none", early, err)
	}

	if err := st.SetPopular(ctx, []Popular{
		{Name: "pkg:pypi/Foo_Bar", Ecosystem: "pypi", Source: "top", Rank: 3000},
		{Name: "pkg:pypi/foo-bar", Ecosystem: "pypi", Source: "top", Rank: 12},
	}); err != nil {
		t.Fatal(err)
	}
	var name string
	var rank int
	if err := st.pool.QueryRow(ctx, `SELECT purl_base, rank FROM popular_packages`).Scan(&name, &rank); err != nil {
		t.Fatal(err)
	}
	if name != "pkg:pypi/foo-bar" || rank != 12 {
		t.Errorf("popular %s rank %d, want one spelling at the better rank", name, rank)
	}

	chain, err := st.Ancestry(ctx, script)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 2 || !bytes.Equal(chain[0].SHA256, script) || chain[0].Depth != 0 ||
		!bytes.Equal(chain[1].SHA256, pkg) || chain[1].Depth != 1 || chain[1].Name != "pkg:npm/left-pad" {
		t.Errorf("ancestry %+v, want the script, then the package holding it", chain)
	}
	if _, err := st.Ancestry(ctx, nowhere); !errors.Is(err, ErrNotFound) {
		t.Errorf("ancestry of an unknown file: %v, want ErrNotFound", err)
	}
}

// An anonymous leaf (a payload decoded or carved out of its holder) is listed
// by its holder but no archive reader can produce it: only a path of its own
// holds it, so a producer is never told to skip sending its bytes.
func TestAnonymousLeafIsNotHeldThroughItsHolder(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	r := archive()
	r.header = strings.Replace(r.header, `"files":2`, `"files":3`, 1)
	r.reports = append(r.reports, `{"traits":[{"id":"c::carved","crit":3}]}`)
	r.files[0]["contents"] = map[string]any{
		"children": []int{1, 2},
		"paths":    []string{"package/install.js", "##base64@0x40"},
	}
	r.files = append(r.files, map[string]any{
		"sha256": sum("decoded bytes"), "size": 2000, "type": "elf", "report": sum(r.reports[2]),
		"verdict": map[string]any{"outcome": "ok", "class": "benign", "fires_at": -1, "by": "ml"},
		"ml":      map[string]any{"class": "benign", "fires_at": -1, "prob": 0.01},
	})
	r.write(ctx, t, st)
	pkg, script, leaf := digestOf("package bytes"), digestOf("script bytes"), digestOf("decoded bytes")
	ingest(ctx, t, st, QueueNew, Arrival{SHA256: pkg, Size: 4000, Path: "incoming/pkg.tgz"})

	held, err := st.Held(ctx, [][]byte{pkg, script, leaf})
	if err != nil {
		t.Fatal(err)
	}
	for _, sha := range held {
		if bytes.Equal(sha, leaf) {
			t.Errorf("held %x: the leaf cannot be extracted from its holder", held)
		}
	}
	if len(held) != 2 {
		t.Errorf("held %x, want the package and its named member", held)
	}
	src, err := st.Source(ctx, leaf)
	if err != nil {
		t.Fatal(err)
	}
	if src.Holder != nil || len(src.Paths) != 0 {
		t.Errorf("leaf source %+v, want nowhere to read it", src)
	}
	if src, err := st.Source(ctx, script); err != nil || src.Holder == nil || src.Holder.Member != "package/install.js" {
		t.Errorf("named member source %+v, %v; want its holder", src, err)
	}
}

// A member of several archives is read out of one this server can extract
// from, though an older one it cannot lists it too, and out of that only when
// there is no other: the refusal then names the format that is missing.
func TestSourcePrefersReadableHolder(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	script := digestOf("script bytes")
	for _, a := range []struct{ bytes, fileType, path string }{
		{"installer bytes", "ole", "incoming/setup.msi"},
		{"package bytes", "npm", "incoming/pkg.tgz"},
	} {
		r := archive()
		r.files[0]["sha256"], r.files[0]["type"] = sum(a.bytes), a.fileType
		r.write(ctx, t, st)
		ingest(ctx, t, st, QueueNew, Arrival{SHA256: digestOf(a.bytes), Size: 4000, Path: a.path})
		src, err := st.Source(ctx, script)
		if err != nil {
			t.Fatal(err)
		}
		if src.Holder == nil || src.Holder.FileType != a.fileType {
			t.Errorf("with %s stored, holder %+v; want it", a.path, src.Holder)
		}
	}
}
