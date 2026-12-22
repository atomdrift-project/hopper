package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
