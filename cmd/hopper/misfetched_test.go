package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

// An upload claiming a release its URL contradicts is filed under the one
// downloaded, and its sidecar keeps the claim.
func TestUploadSettlesVersion(t *testing.T) {
	sidecar := &hopper.Sidecar{
		Package: hopper.PackageRef{Name: "@ornikar/repo-config", Version: "15.3.4", PURL: "pkg:npm/%40ornikar/repo-config@15.3.4"},
		Fetch:   hopper.Fetch{URL: "https://registry.npmmirror.com/@ornikar/repo-config/-/repo-config-15.3.13.tgz"},
	}
	s := uploadSample(strings.Repeat("a", 64), "@ornikar-repo-config-15.3.13.tgz", "pending/x.tgz", 1, sidecar)
	if s.Version != "15.3.13" {
		t.Errorf("version %q, want the one downloaded, 15.3.13", s.Version)
	}
	if !strings.Contains(string(s.Provenance), `"version":"15.3.4"`) {
		t.Errorf("sidecar %s lost the claim", s.Provenance)
	}

	sidecar.Fetch.URL = "https://registry.npmmirror.com/@ornikar/repo-config/-/repo-config-15.3.4.tgz"
	if s := uploadSample(strings.Repeat("a", 64), "x.tgz", "pending/x.tgz", 1, sidecar); s.Version != "15.3.4" {
		t.Errorf("version %q, want the claim its URL bears out, 15.3.4", s.Version)
	}

	// A PyPI release may hold a file whose name states another version.
	sidecar = &hopper.Sidecar{
		Package: hopper.PackageRef{Name: "camfr", Version: "20080819", PURL: "pkg:pypi/camfr@20080819"},
		Fetch: hopper.Fetch{
			At:  time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC),
			URL: "https://files.pythonhosted.org/packages/23/f7/c656/camfr-0.0.0-py310-none-manylinux_2_24_x86_64.whl",
		},
	}
	if s := uploadSample(strings.Repeat("a", 64), "camfr-0.0.0-py310-none-manylinux_2_24_x86_64.whl", "pending/x.whl", 1, sidecar); s.Version != "20080819" {
		t.Errorf("version %q, want the release claimed, 20080819", s.Version)
	}
}

// A walk reads the same claim from the sidecar beside the file, and settles it
// the same way: otherwise it would file an old mistake again.
func TestWalkSettlesVersion(t *testing.T) {
	file := filepath.Join(t.TempDir(), "@ornikar-repo-config-15.3.13.tgz")
	body := bytes.Repeat([]byte("x"), 4096)
	sidecar := `{"package":{"name":"@ornikar/repo-config","version":"15.3.4","purl":"pkg:npm/%40ornikar/repo-config@15.3.4"},
		"fetch":{"url":"https://registry.npmmirror.com/@ornikar/repo-config/-/repo-config-15.3.13.tgz"}}`
	for name, data := range map[string][]byte{file: body, file + sidecarSuffix: []byte(sidecar)} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := hashFile(t.Context(), labeledPath{path: file, label: "bad"}, "harvest", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := r.sample; s.PURLBase != "pkg:npm/%40ornikar/repo-config" || s.Version != "15.3.13" {
		t.Errorf("filed as %s %s, want the release downloaded, 15.3.13", s.PURLBase, s.Version)
	}
}

// Only rows whose URL names another release are corrected; the query lets
// through some that merely spell one version two ways, and PyPI files whose
// name their uploader chose.
func TestMisfetched(t *testing.T) {
	during, after := time.Date(2026, 6, 7, 23, 0, 0, 0, time.UTC), time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	const wheels = "https://files.pythonhosted.org/packages/0d/"
	rows := []store.Misfetched{
		{ID: 1, Name: "pkg:pypi/ufish", Version: "0.1.3", URL: wheels + "ufish-0.1.1-py3-none-any.whl", Label: "bad", FetchedAt: &during},
		{ID: 2, Name: "pkg:pypi/tensorboardx", Version: "1.6.0", URL: wheels + "tensorboardX-1.6-py2.py3-none-any.whl", Label: "bad"},
		{ID: 3, Name: "pkg:npm/a", Version: "1.0.0", URL: "https://registry.npmjs.org/a/-/a-1.0.1.tgz", Label: "good"},
		{ID: 4, Name: "pkg:pypi/camfr", Version: "20080819", URL: wheels + "camfr-0.0.0-py310-none-any.whl", FetchedAt: &after},
	}
	wrong, fixes, bad := misfetched("file", rows)
	if want := []store.Misfetched{rows[0], rows[2]}; !slices.Equal(wrong, want) || bad != 1 {
		t.Errorf("wrong %+v (%d bad), want %+v (1 bad)", wrong, bad, want)
	}
	if want := []store.VersionFix{{ID: 1, From: "0.1.3", To: "0.1.1"}, {ID: 3, From: "1.0.0", To: "1.0.1"}}; !slices.Equal(fixes, want) {
		t.Errorf("fixes %+v, want %+v", fixes, want)
	}
}
