package store

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper/scanresult"
)

// rebuilt is Result for sha, through Encode and back, as a client reads it.
func rebuilt(t *testing.T, st *Store, sha string) []scanresult.File {
	t.Helper()
	digest, err := hex.DecodeString(sha)
	if err != nil {
		t.Fatal(err)
	}
	files, err := st.Result(t.Context(), digest)
	if err != nil {
		t.Fatalf("result: %v", err)
	}
	body, err := scanresult.Encode(files)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if files, err = scanresult.Decode(body); err != nil {
		t.Fatalf("decode: %v\n%s", err, body)
	}
	return files
}

// plain is a file with its JSON decoded, so that key order does not matter,
// and without the parts of the stamp the store does not keep.
func plain(t *testing.T, f *scanresult.File) map[string]any {
	t.Helper()
	parse := func(raw json.RawMessage) (v any) {
		if raw != nil {
			if err := json.Unmarshal(raw, &v); err != nil {
				t.Fatalf("unmarshal %s: %v", raw, err)
			}
		}
		return v
	}
	out := map[string]any{
		"sha256": hex.EncodeToString(f.SHA256), "size": f.Size, "type": f.Type, "ident": parse(f.Ident),
		"verdict": parse(f.Verdict), "report": string(f.ReportLine), "children": f.Children, "paths": f.Paths,
		"refs": f.Refs, "at": f.Scan.At, "engine": f.Scan.Engine, "ruleset": f.Scan.Ruleset,
	}
	for name, obj := range f.Jurors {
		out["juror "+name] = parse(obj)
		// A juror that names no outcome is one that succeeded.
		if juror, ok := out["juror "+name].(map[string]any); ok && juror["outcome"] == nil {
			juror["outcome"] = "ok"
		}
	}
	for name, obj := range f.Scanners {
		out["scanner "+name] = parse(obj)
	}
	return out
}

// What a scan uploads comes back whole, but for a member's silent juror.
func TestResultRebuildsUpload(t *testing.T) {
	st := open(t)
	r := archive()
	r.files[0]["llm"] = map[string]any{"outcome": "ok", "class": "hostile", "fires_at": 3, "reason": "Fetches <b> & runs it."}
	r.files[0]["ident"] = map[string]any{"name": map[string]any{"value": "left-pad"}}
	r.files[0]["scanners"] = map[string]any{"clamav": map[string]any{
		"outcome": "ok", "class": "hostile", "engine": "1.4", "ruleset": "db1", "signature": "Js.Dropper",
	}}
	r.reports[0] = `{"mol":"O₂(Xe₂C)Md","traits":[{"id":"a::root","crit":4}]}`
	r.files[0]["report"] = sum(r.reports[0])
	r.write(t.Context(), t, st)
	sent, err := scanresult.Decode(r.body(t).Bytes())
	if err != nil {
		t.Fatal(err)
	}

	// The store keeps no row for a member's juror that found nothing.
	delete(sent[1].Jurors, "ml")

	got := rebuilt(t, st, sum("package bytes"))
	if len(got) != len(sent) {
		t.Fatalf("rebuilt %d files, want %d", len(got), len(sent))
	}
	for i := range sent {
		if g, w := plain(t, &got[i]), plain(t, &sent[i]); !reflect.DeepEqual(g, w) {
			t.Errorf("file %d:\n got %v\nwant %v", i, g, w)
		}
	}

	// A member is served on its own too.
	if alone := rebuilt(t, st, sum("script bytes")); len(alone) != 1 || string(alone[0].ReportLine) != r.reports[1] {
		t.Errorf("member alone: %d files, report %q", len(alone), alone[0].ReportLine)
	}
}

// A nested archive found at two paths lists its own members once.
func TestResultListsSharedMembersOnce(t *testing.T) {
	st := open(t)
	r := archive()
	inner := sum("inner archive")
	r.header = strings.Replace(r.header, `"files":2`, `"files":3`, 1)
	r.files[0]["contents"] = map[string]any{"children": []int{2, 2}, "paths": []string{"a.zip", "b.zip"}}
	r.files = append(r.files, map[string]any{
		"sha256": inner, "size": 500, "type": "zip",
		"contents": map[string]any{"children": []int{1}, "paths": []string{"install.js"}},
	})
	r.write(t.Context(), t, st)

	got := rebuilt(t, st, sum("package bytes"))
	if len(got) != 3 {
		t.Fatalf("rebuilt %d files, want 3", len(got))
	}
	if !reflect.DeepEqual(got[0].Paths, []string{"a.zip", "b.zip"}) || got[0].Children[0] != got[0].Children[1] {
		t.Errorf("artifact holds %v at %v, want one file at two paths", got[0].Children, got[0].Paths)
	}
	if nested := got[got[0].Children[0]]; !reflect.DeepEqual(nested.Paths, []string{"install.js"}) {
		t.Errorf("nested archive lists %v, want install.js once", nested.Paths)
	}
}

func TestResultNotFound(t *testing.T) {
	st := open(t)
	r := archive()
	delete(r.files[0], "report")
	r.reports = r.reports[1:]
	r.write(t.Context(), t, st)
	for name, sha := range map[string]string{"unknown": sum("nobody"), "no report": sum("package bytes")} {
		digest, err := hex.DecodeString(sha)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Result(t.Context(), digest); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: error %v, want ErrNotFound", name, err)
		}
	}
}
