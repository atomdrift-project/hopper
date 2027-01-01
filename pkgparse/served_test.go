package pkgparse

import (
	"testing"
	"time"
)

func TestServedVersion(t *testing.T) {
	const wheels = "https://files.pythonhosted.org/packages/63/8c/05d1/"
	for _, tc := range []struct{ name, url, purl, claimed, want string }{
		// Files stored under the release a feed named, not the one fetched.
		{"npm mirror", "https://registry.npmmirror.com/@ornikar/repo-config/-/repo-config-15.3.13.tgz", "pkg:npm/%40ornikar/repo-config", "15.3.4", "15.3.13"},
		{"npm unscoped, versioned purl", "https://registry.npmjs.org/n8n-mcp/-/n8n-mcp-2.59.4.tgz", "pkg:npm/n8n-mcp@2.59.3", "2.59.3", "2.59.4"},
		{"npm shared prefix", "https://registry.npmjs.org/@ornikar/monorepo-config/-/monorepo-config-14.3.1.tgz", "pkg:npm/%40ornikar/monorepo-config", "14.3.10", "14.3.1"},
		{"npm prerelease", "https://registry.npmjs.org/@joyfill/components/-/components-4.0.0-rc24.tgz", "pkg:npm/%40joyfill/components", "4.0.0-rc24-2773-beta.4", "4.0.0-rc24"},
		{"wheel", wheels + "dynamo_release-1.4.0-py3-none-any.whl", "pkg:pypi/dynamo-release", "1.5.4", "1.4.0"},
		{"sdist", wheels + "embiggen-0.11.95.tar.gz", "pkg:pypi/embiggen", "0.11.97", "0.11.95"},
		{"sdist, other spelling", wheels + "napari_ufish-0.0.1.tar.gz", "pkg:pypi/napari-ufish", "0.0.2", "0.0.1"},
		{
			"open vsx", "https://open-vsx.org/api/checkmarx/ast-results/2.68.0/file/checkmarx.ast-results-2.68.0.vsix",
			"pkg:vscode-extension/checkmarx/ast-results?repository_url=https:%2F%2Fopen-vsx.org", "2.53.0", "2.68.0",
		},
		{"open vsx platform", "https://open-vsx.org/api/a/b/linux-x64/2.0.0/file/a.b-2.0.0@linux-x64.vsix", "pkg:vscode-extension/a/b", "1.0.0", "2.0.0"},

		// One release, spelled two ways.
		{"same", "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", "pkg:npm/left-pad", "1.3.0", "1.3.0"},
		{"npm build metadata", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "pkg:npm/a", "1.0.0+build.5", "1.0.0+build.5"},
		{"npm leading v", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "pkg:npm/a", "v1.0.0", "v1.0.0"},
		{"pep 440 zeros", wheels + "tensorboardX-1.6-py2.py3-none-any.whl", "pkg:pypi/tensorboardx", "1.6.0", "1.6.0"},
		{"pep 440 dev", wheels + "holidays-0.111.dev20261214214318-py3-none-any.whl", "pkg:pypi/holidays", "0.111.0.dev20261214214318", "0.111.0.dev20261214214318"},
		{"pep 440 pre", wheels + "a-1.0b2.tar.gz", "pkg:pypi/a", "1.0.0-beta.2", "1.0.0-beta.2"},
		{"pep 440 post", wheels + "ctx-0.1.2-1.tar.gz", "pkg:pypi/ctx", "0.1.2.post1", "0.1.2.post1"},
		{"pep 440 calendar", wheels + "a-2023.1.5.tar.gz", "pkg:pypi/a", "2023.01.05", "2023.01.05"},

		{"pep 440 local", wheels + "warpctc_pytorch-0.2.1+torch11.cpu-cp36-cp36m-manylinux1_x86_64.whl", "pkg:pypi/warpctc-pytorch", "0.2.1", "0.2.1"},
		{"npm stage, by digest", "https://registry.npmjs.org/@latcher/alb/-/alb-0.0.0-stage.tgz", "pkg:npm/%40latcher/alb", "0.0.0-stage.84cf42662117", "0.0.0-stage.84cf42662117"},

		// Nothing to say.
		{"no claim", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "pkg:npm/a", "", ""},
		{"no url", "", "pkg:npm/a", "1.0.0", "1.0.0"},
		{"bad url", "http://[::1", "pkg:npm/a", "1.0.0", "1.0.0"},
		{"no name", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "", "2.0.0", "2.0.0"},
		{"another npm package", "https://registry.npmjs.org/b/-/b-2.0.0.tgz", "pkg:npm/a", "1.0.0", "1.0.0"},
		{"name is a suffix", "https://registry.npmjs.org/not-a/-/not-a-2.0.0.tgz", "pkg:npm/a", "1.0.0", "1.0.0"},
		{"another pypi package", wheels + "evil_a-2.0.0-py3-none-any.whl", "pkg:pypi/a", "1.0.0", "1.0.0"},
		{"longer pypi name", wheels + "a-b-2.0.0.tar.gz", "pkg:pypi/a", "1.0.0", "1.0.0"},
		{"formula built from npm", "https://registry.npmjs.org/deepline/-/deepline-0.4.124.tgz", "pkg:brew/deepline", "0.4.118", "0.4.118"},
		{"name tail glued on", "https://registry.npmjs.org/@girs/abi-3.0/-/abi-3.0-4.7.0.tgz", "pkg:npm/%40girs/abi-3.0", "3.0-4.7.0", "3.0-4.7.0"},
		{"wheel tags glued on", wheels + "gcsfs-2026.2.0-py3-none-any.whl", "pkg:pypi/gcsfs", "2026.2.0-py3-none-any", "2026.2.0-py3-none-any"},
		{"extension from elsewhere", "https://example.com/api/a/b/2.0.0/file/a.b-2.0.0.vsix", "pkg:vscode-extension/a/b", "1.0.0", "1.0.0"},
		{"not a registry url", "https://example.com/a-2.0.0.tgz", "pkg:npm/a", "1.0.0", "1.0.0"},
	} {
		if got := ServedVersion(tc.url, tc.purl, tc.claimed, nil); got != tc.want {
			t.Errorf("%s: ServedVersion(%q, %q, %q) = %q, want %q", tc.name, tc.url, tc.purl, tc.claimed, got, tc.want)
		}
	}
}

// A PyPI file name proves a mistake only while forager could make it; an npm
// URL proves one whenever it was fetched.
func TestServedVersionFetched(t *testing.T) {
	const (
		camfr = "https://files.pythonhosted.org/packages/23/f7/c656/camfr-0.0.0-py310-none-manylinux_2_24_x86_64.whl"
		ipc   = "https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.0.tgz"
	)
	during, after := foragerFixed.Add(-time.Second), foragerFixed
	for _, tc := range []struct {
		fetched                  *time.Time
		url, purl, claimed, want string
	}{
		{&during, camfr, "pkg:pypi/camfr", "20080819", "0.0.0"},
		{&after, camfr, "pkg:pypi/camfr", "20080819", "20080819"},
		{&after, ipc, "pkg:npm/node-ipc", "11.1.0", "10.1.0"},
	} {
		if got := ServedVersion(tc.url, tc.purl, tc.claimed, tc.fetched); got != tc.want {
			t.Errorf("ServedVersion(%q) fetched %v = %q, want %q", tc.url, tc.fetched, got, tc.want)
		}
	}
}
