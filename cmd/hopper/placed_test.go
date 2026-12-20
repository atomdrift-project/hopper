package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// placeFile writes a collector's file and its sidecar at rel under root.
func placeFile(t *testing.T, root, rel string, content []byte, feed, url string) (sha string) {
	t.Helper()
	abs := filepath.Join(root, filepath.FromSlash(rel))
	mustMkdirAll(t, filepath.Dir(abs))
	mustWriteFile(t, abs, content)
	sha = hexSum(content)
	mustWriteFile(t, abs+sidecarSuffix, fmt.Appendf(nil,
		`{"schema_version":"1.0","artifact":{"filename":%q,"sha256":%q},`+
			`"fetch":{"at":"2026-12-20T03:00:00Z","url":%q,"category":"bad","collector":"forager"},`+
			`"feed":{"source_id":%q,"format":"test.v1","at":"2026-12-20T03:00:00Z","status":"complete"}}`,
		filepath.Base(rel), sha, url, feed))
	return sha
}

func postPlaced(t *testing.T, api *apiServer, paths ...string) placedResponse {
	t.Helper()
	body, err := json.Marshal(placedRequest{Path: paths})
	if err != nil {
		t.Fatal(err)
	}
	code, out := call(t, api.handlePlaced, http.MethodPost, "/v1/intake/placed", string(body), nil)
	if code != http.StatusOK {
		t.Fatalf("placed: %d %s", code, out)
	}
	var resp placedResponse
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

// A file reported as placed is catalogued with its sidecar's claims and queued
// at once, with no walk. Reporting it again, and the walk reaching it later,
// change nothing.
func TestPlacedRecordsWithoutWalk(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()
	api, db := walkAPI(t)
	cache, err := openHashCache(ctx, filepath.Join(t.TempDir(), "hash.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer cache.close(ctx)
	root := t.TempDir()
	api.dataRoot, api.hashes, api.placedSem = root, cache, make(chan struct{}, 1)

	const rel = "incoming/forager/_unknown/sha256/triage/ab/sample.exe"
	const url = "https://tria.ge/api/v0/samples/261220-abc/sample"
	sha := placeFile(t, root, rel, []byte("bytes tria.ge served us"), "triage", url)

	if got, want := postPlaced(t, api, rel, rel), (placedResponse{Recorded: 2, New: 1}); got != want {
		t.Errorf("first report = %+v, want %+v", got, want)
	}
	row := func() (path, source, feed, label string, queued int) {
		t.Helper()
		if err := db.pool.QueryRow(ctx, `SELECT l.path, l.source, l.feed, s.label::text, (SELECT count(*) FROM queue q WHERE q.sample_id = s.id)
			FROM samples s JOIN locations l ON l.sample_id = s.id WHERE s.sha256 = decode($1, 'hex')`, sha).
			Scan(&path, &source, &feed, &label, &queued); err != nil {
			t.Fatal(err)
		}
		return path, source, feed, label, queued
	}
	check := func(when string) {
		t.Helper()
		path, source, feed, label, queued := row()
		if path != rel || source != "forager" || feed != "triage" || label != "unknown" || queued != 1 {
			t.Errorf("%s: path %q source %q feed %q label %q queued %d", when, path, source, feed, label, queued)
		}
	}
	check("after the report")
	if s, err := db.SampleBySHA256(ctx, sha); err != nil || s.URL != url {
		t.Errorf("sample = %+v, %v; want url %s", s, err, url)
	}

	if got, want := postPlaced(t, api, rel), (placedResponse{Recorded: 1}); got != want {
		t.Errorf("second report = %+v, want %+v", got, want)
	}
	check("after a second report")

	loadAll(ctx, func() {}, nil, newWorkerTracker(), api, cache,
		[]struct{ dir, label string }{{filepath.Join(root, "incoming"), "unknown"}}, "harvest", 1, false, 0, "", nil, 0, false, false)
	check("after the walk")
	if api.progress.cacheHits.Load() != 1 {
		t.Errorf("the walk read the file again: %d cache hits, want 1", api.progress.cacheHits.Load())
	}
}

// Only a sample under incoming/forager, reached without a symlink, is
// recorded, and a path that is not one does not hold up the rest.
func TestPlacedSkipsWhatItMustNotRecord(t *testing.T) {
	useTestClassifier(t)
	api, db := walkAPI(t)
	root := t.TempDir()
	api.dataRoot = root
	const good = "incoming/forager/npm/npmjs.org/_/ok/ok-1.0.0.tgz"
	placeFile(t, root, good, []byte("a perfectly ordinary package"), "npm", "https://registry.npmjs.org/ok/-/ok-1.0.0.tgz")
	placeFile(t, root, "good/trusted.tgz", []byte("in a labelled pool already"), "npm", "https://example.com/")
	placeFile(t, root, "incoming/scan/other.tgz", []byte("another producer's upload"), "npm", "https://example.com/")
	placeFile(t, root, "incoming/forager/.tmp/half.tgz", []byte("still being written here"), "npm", "https://example.com/")
	mustWriteFile(t, filepath.Join(root, "incoming", "forager", "tiny"), []byte("tiny"))
	outside := t.TempDir()
	mustWriteFile(t, filepath.Join(outside, "secret"), []byte("not hopper's to read at all"))
	for link, target := range map[string]string{
		"link-file": filepath.Join(outside, "secret"), "link-dir": outside, "link-pool": filepath.Join(root, "good"),
	} {
		if err := os.Symlink(target, filepath.Join(root, "incoming", "forager", link)); err != nil {
			t.Fatal(err)
		}
	}

	bad := []string{
		"",
		"good/trusted.tgz",
		"incoming/scan/other.tgz",
		"incoming/forager/../../good/trusted.tgz",
		"/etc/passwd",
		filepath.Join(root, good),
		"incoming/forager",
		"incoming/forager/npm",
		"incoming/forager/gone.tgz",
		"incoming/forager/tiny",
		"incoming/forager/.tmp/half.tgz",
		good + sidecarSuffix,
		"incoming/forager/link-file",
		"incoming/forager/link-dir/secret",
		"incoming/forager/link-pool/trusted.tgz",
		"incoming/forager/nul\x00",
	}
	if got, want := postPlaced(t, api, append(bad, good)...), (placedResponse{Recorded: 1, New: 1, Skipped: len(bad)}); got != want {
		t.Errorf("placed = %+v, want %+v", got, want)
	}
	var paths []string
	if err := db.pool.QueryRow(t.Context(), `SELECT array_agg(path) FROM locations`).Scan(&paths); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 || paths[0] != good {
		t.Errorf("recorded %q, want only %q", paths, good)
	}
}

// A placed file is classified as the walk would: one postdoc does not
// recognize is not recorded, and the walk that follows asks postdoc about
// neither file.
func TestPlacedRecordsOnlySamples(t *testing.T) {
	ctx := t.Context()
	api, db := walkAPI(t)
	cache, err := openHashCache(ctx, filepath.Join(t.TempDir(), "hash.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer cache.close(ctx)
	root := t.TempDir()
	api.dataRoot, api.hashes = root, cache
	const sample, notes = "incoming/forager/bazaar/ab/dropper.exe", "incoming/forager/bazaar/ab/notes.txt"
	sha := placeFile(t, root, sample, []byte("a dropper bazaar served us"), "bazaar", "https://bazaar.abuse.ch/x")
	placeFile(t, root, notes, []byte("just some words, nothing more"), "bazaar", "https://bazaar.abuse.ch/y")
	runs := stubClassifier(t, func([]string) (map[string]string, error) {
		return map[string]string{filepath.Join(root, filepath.FromSlash(sample)): "pe"}, nil
	})

	if got, want := postPlaced(t, api, sample, notes), (placedResponse{Recorded: 1, New: 1, Skipped: 1}); got != want {
		t.Errorf("placed = %+v, want %+v", got, want)
	}

	loadAll(ctx, func() {}, nil, newWorkerTracker(), api, cache,
		[]struct{ dir, label string }{{filepath.Join(root, "incoming"), "unknown"}}, "harvest", 1, false, 0, "", nil, 0, false, false)
	if len(*runs) != 1 {
		t.Errorf("postdoc ran %d times, want once: the walk had nothing left to ask (%v)", len(*runs), *runs)
	}
	var paths []string
	if err := db.pool.QueryRow(ctx, `SELECT array_agg(l.path) FROM locations l JOIN samples s ON s.id = l.sample_id
		WHERE s.sha256 = decode($1, 'hex')`, sha).Scan(&paths); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.pool.QueryRow(ctx, `SELECT count(*) FROM locations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 || len(paths) != 1 || paths[0] != sample {
		t.Errorf("%d locations, the sample's %q; want the sample's alone", n, paths)
	}
}

func TestPlacedRejections(t *testing.T) {
	code, _ := call(t, (&apiServer{}).handlePlaced, http.MethodPost, "/v1/intake/placed", `{"path":[]}`, nil)
	if code != http.StatusServiceUnavailable {
		t.Errorf("before the store is open: %d, want 503", code)
	}

	api, _, _ := verdictAPI(t)
	tooMany, err := json.Marshal(placedRequest{Path: make([]string, maxPlacedBatch+1)})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body, code string
		status           int
	}{
		{"not json", `{"path":`, "invalid_json", http.StatusBadRequest},
		{"too many", string(tooMany), "too_many_paths", http.StatusRequestEntityTooLarge},
	} {
		status, out := call(t, api.handlePlaced, http.MethodPost, "/v1/intake/placed", tc.body, nil)
		if status != tc.status || !strings.Contains(out, `"code":"`+tc.code+`"`) {
			t.Errorf("%s: %d %s; want %d %s", tc.name, status, out, tc.status, tc.code)
		}
	}

	// A second batch is told to come back rather than read beside the first.
	api.placedSem = make(chan struct{}, 1)
	api.placedSem <- struct{}{}
	w := httptest.NewRecorder()
	api.handlePlaced(w, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/intake/placed", strings.NewReader(`{"path":["x"]}`)))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Errorf("while another batch is read: %d, Retry-After %q; want 503 and a delay", w.Code, w.Header().Get("Retry-After"))
	}
}
