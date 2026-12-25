package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

// A file is served from the newest of its paths it is still at. A path it is
// not at is forgotten, but only where the data root is authoritative: not on
// a mirror missing bytes (--dataset-incomplete), and not with a required
// mount absent, where every path under it would look gone.
func TestHandleFileFromStore(t *testing.T) {
	content := []byte("bytes a worker downloads")
	sha := hexSum(content)
	const older, newer = "good/a/copy.bin", "good/b/copy.bin"
	for _, tc := range []struct {
		name       string
		onDisk     bool // older is on disk; newer never is
		incomplete bool
		mount      string
		wantCode   int
		wantPaths  []string
	}{
		{name: "falls back and forgets", onDisk: true, wantCode: http.StatusOK, wantPaths: []string{older}},
		{name: "gone everywhere", wantCode: http.StatusGone, wantPaths: nil},
		{name: "partial mirror", incomplete: true, wantCode: http.StatusGone, wantPaths: []string{newer, older}},
		{name: "mount missing", mount: "pending", wantCode: http.StatusGone, wantPaths: []string{newer, older}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api, st, _ := verdictAPI(t)
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			api.dataRoot, api.allowedDirs, api.datasetIncomplete = root, []string{root}, tc.incomplete
			if tc.mount != "" {
				api.requiredMounts = []string{tc.mount}
			}
			for _, rel := range []string{older, newer} {
				if _, err := st.Ingest(t.Context(), []store.Arrival{{SHA256: digestOf(sha), Size: int64(len(content)), Path: rel, Label: "good"}}, store.QueueNew); err != nil {
					t.Fatal(err)
				}
			}
			if tc.onDisk {
				mustMkdirAll(t, filepath.Join(root, filepath.Dir(older)))
				if err := os.WriteFile(filepath.Join(root, older), content, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			r := httptest.NewRequest(http.MethodGet, "/v1/files/"+sha, http.NoBody)
			r.SetPathValue("sha256", sha)
			w := httptest.NewRecorder()
			api.handleFile(w, r)
			if w.Code != tc.wantCode {
				t.Fatalf("status %d %s, want %d", w.Code, w.Body, tc.wantCode)
			}
			if tc.wantCode == http.StatusOK && w.Body.String() != string(content) {
				t.Errorf("served %q", w.Body)
			}
			// "public" would let a shared cache answer callers without a token.
			if cc := w.Header().Get("Cache-Control"); tc.wantCode == http.StatusOK && !strings.HasPrefix(cc, "private,") {
				t.Errorf("Cache-Control %q on authenticated bytes", cc)
			}
			l, err := st.LabelOf(t.Context(), digestOf(sha))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(l.Paths, tc.wantPaths) {
				t.Errorf("paths %q, want %q", l.Paths, tc.wantPaths)
			}
		})
	}
}

// A member is served out of a package whose type names its ecosystem, not its
// format, with the decompressed-archive cache and without it.
func TestStreamMemberOfPackage(t *testing.T) {
	const body = "module.exports = 1\n"
	var tgz bytes.Buffer
	gw := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(gw)
	if err := tw.WriteHeader(&tar.Header{Name: "package/index.js", Size: int64(len(body)), Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, body); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(tw.Close(), gw.Close()); err != nil {
		t.Fatal(err)
	}
	var ko bytes.Buffer
	gw = gzip.NewWriter(&ko)
	if _, err := io.WriteString(gw, body); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	cache, err := newExtractCache(t.TempDir(), 1<<20, 1<<20, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, fileType, member string
		archive                []byte
	}{
		{"npm package", "npm", "package/index.js", tgz.Bytes()},
		{"compressed file", "gz", "tool.ko", ko.Bytes()},
	} {
		path := filepath.Join(t.TempDir(), "archive")
		if err := os.WriteFile(path, tc.archive, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, api := range []*apiServer{{extractCache: cache}, {}} {
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			stat, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/v1/files/x", http.NoBody)
			api.streamOpenedMember(t.Context(), w, r, f, stat, &hopper.Sample{SHA256: tc.name, FileType: tc.fileType}, tc.member, "x")
			if err := f.Close(); err != nil {
				t.Error(err)
			}
			if w.Code != http.StatusOK || w.Body.String() != body {
				t.Errorf("%s, cache %t: status %d, body %q", tc.name, api.extractCache != nil, w.Code, w.Body)
			}
		}
	}
}
