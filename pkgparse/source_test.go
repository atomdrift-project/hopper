package pkgparse

import "testing"

func TestSource(t *testing.T) {
	for _, tt := range []struct{ purl, want string }{
		{"pkg:npm/left-pad@1.3.0", "npm"},
		{"pkg:npm/%40babel/core", "npm"},
		{"pkg:pypi/requests", "pypi"},
		{"pkg:golang/github.com/foo/bar", "golang"},
		{"pkg:rpm/fedora/3cpio", "fedora"},
		{"pkg:rpm/redhat/openssl@3.0.7", "redhat"},
		{"pkg:deb/debian/curl@8.5.0?arch=amd64", "debian"},
		{"pkg:apk/wolfi/glibc", "wolfi"},
		{"pkg:alpm/arch/389-ds-base", "arch"},
		{"pkg:alpm/aur/yay", "aur"},
		{"pkg:aur/yay?repository_url=https:%2F%2Faur.archlinux.org", "aur"},
		{"pkg:vscode-extension/00index/remote-port-forward-ui?repository_url=https:%2F%2Fopen-vsx.org", "openvsx"},
		{"pkg:vscode-extension/ms-python/python@2024.1.0", "vscode"},
		{"pkg:chrome-extension/aaafpmgbaoknfgehjbjhpmlpmmifhhfp", "chrome"},
		{"pkg:firefox/ublock-origin", "firefox"},
		{"pkg:maven/org.example/lib?repository_url=https:%2F%2Frepo.example.com", "maven"},
		{"pkg:huggingface/unsloth/model", "huggingface"},
		{"not a purl", ""},
		{"", ""},
	} {
		if got := Source(tt.purl); got != tt.want {
			t.Errorf("Source(%q) = %q, want %q", tt.purl, got, tt.want)
		}
	}
}

// A store keeps its source name when its PURL takes the spec's type, so the
// facets filed before the types changed still match.
func TestStoreSource(t *testing.T) {
	for purl, want := range map[string]string{
		"pkg:brew/wget":                                       "homebrew",
		"pkg:homebrew/wget":                                   "homebrew",
		"pkg:brew/homebrew/cask/firefox":                      "homebrew-cask",
		"pkg:homebrew-cask/firefox":                           "homebrew-cask",
		"pkg:nix/nixpkgs/jq":                                  "nixpkgs",
		"pkg:terraform-module/terraform-aws-modules/vpc/aws":  "terraform_modules",
		"pkg:opentofu/hashicorp/aws":                          "opentofu",
		"pkg:pulumi/aws":                                      "pulumi",
		"pkg:ansible/community/general":                       "ansible_galaxy",
		"pkg:ebuild/app-misc/ani-cli":                         "gentoo",
		"pkg:powershell/Pester":                               "powershellgallery",
		"pkg:edge-extension/odfafepnkmbhccpbejgmiehpchacaeak": "edge",
		"pkg:winget/Microsoft.PowerToys":                      "winget",
	} {
		got := Source(purl)
		if got != want {
			t.Errorf("Source(%q) = %q, want %q", purl, got, want)
		}
		if !Registry(got) {
			t.Errorf("Registry(%q) = false", got)
		}
	}
}

func TestFeedSource(t *testing.T) {
	for _, tt := range []struct{ feed, want string }{
		{"open-vsx.org", "openvsx"},
		{"npmjs.org", "npm"},
		{"registry.npmjs.org", "npm"},
		{"pkg.go.dev", "golang"},
		{"aur.archlinux.org", "aur"},
		{"archlinux.org", "arch"},
		{"chromewebstore.google.com", "chrome"},
		{"addons.mozilla.org", "firefox"},
		{"fedoraproject.org", "fedora"},
		{"gentoo.org", "gentoo"},
		{"hub.docker.com", "oci"},
		{"plugins.jetbrains.com", "jetbrains"},
		{"Open-VSX.org ", "openvsx"},
		{"urlhaus", "urlhaus"},
		{"triage", "triage"},
		// A site that is no registry is named without its public suffix.
		{"powershellgallery.com", "powershellgallery"},
		{"linuxmint.com", "linuxmint"},
		{"rockylinux.org", "rockylinux"},
		{"gitlab.freedesktop.org", "freedesktop"},
		{"extsentry.github.io", "github"},
		{"www.example.co.uk", "example"},
		{"co.uk", "co.uk"},
		// One dataset under several names is one source.
		{"abuse.ch", "abuse.ch"},
		{"datalake.abuse.ch", "abuse.ch"},
		{"datalake-abuse-ch", "abuse.ch"},
		{"bazaar", "malwarebazaar"},
		{"raw.githubusercontent.com", "github"},
		{"cran.r-project.org", "cran"},
		{"hackage.haskell.org", "hackage"},
		{"vsmarketplace", "vscode"},
		{"not a feed!", ""},
		{"", ""},
	} {
		if got := FeedSource(tt.feed); got != tt.want {
			t.Errorf("FeedSource(%q) = %q, want %q", tt.feed, got, tt.want)
		}
		// A source names itself: what the prune of stale facets relies on.
		if got := FeedSource(tt.want); got != tt.want {
			t.Errorf("FeedSource(%q) = %q, want it unchanged", tt.want, got)
		}
	}
	for k, v := range sourceAliases {
		if _, ok := sourceAliases[v]; ok || canonicalSource(v) != v {
			t.Errorf("alias %q → %q: %q is not canonical", k, v, v)
		}
	}
}

func TestRegistry(t *testing.T) {
	// Every registry host's source is a registry; a feed or a site is not.
	for _, host := range []string{
		"npmjs.org", "pypi.org", "rubygems.org", "crates.io", "go.dev", "maven.org", "nuget.org", "packagist.org",
		"open-vsx.org", "marketplace.visualstudio.com", "chromewebstore.google.com", "addons.mozilla.org",
		"archlinux.org", "aur.archlinux.org", "fedoraproject.org", "wolfi.dev", "freebsd.org", "gentoo.org",
		"brew.sh", "hub.docker.com", "github.com", "huggingface.co", "plugins.jetbrains.com", "pub.dev",
	} {
		if src := FeedSource(host); !Registry(src) {
			t.Errorf("Registry(%q) = false, the source of %s", src, host)
		}
	}
	for _, src := range []string{"aikido", "urlhaus", "triage", "virusshare", "linuxmint", "malwarebazaar", ""} {
		if Registry(src) {
			t.Errorf("Registry(%q) = true, want false", src)
		}
	}
}

func TestSightingFeed(t *testing.T) {
	for _, tt := range []struct{ source, want string }{
		{"aikido", "aikido"},
		{"osv", "osv"},
		{"bazaar", "malwarebazaar"},
		{"github-advisories", "ghsa"},
		{"cyclotron:https://www.bleepingcomputer.com/feed/", "bleepingcomputer"},
		{"cyclotron:https://blog.talosintelligence.com/rss/", "talosintelligence"},
		{"cyclotron:https://falhumaid.github.io/DFIR_Radar_RSS/rss.xml", "falhumaid"},
		{"cyclotron:https://feeds.feedburner.com/TheHackersNews", "thehackersnews"},
		{"cyclotron:not a url\x7f", ""},
		{"", ""},
	} {
		if got := SightingFeed(tt.source); got != tt.want {
			t.Errorf("SightingFeed(%q) = %q, want %q", tt.source, got, tt.want)
		}
		if got := SightingFeed(tt.want); got != tt.want {
			t.Errorf("SightingFeed(%q) = %q, want it unchanged", tt.want, got)
		}
	}
}
