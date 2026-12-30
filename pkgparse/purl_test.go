package pkgparse

import "testing"

func TestSourcePURLIdentity(t *testing.T) {
	cases := []struct {
		name             string
		eco, domain, pkg string
		want             string
		wantOK           bool
	}{
		// Language registries resolve from the ecosystem (domain agrees).
		{"npm eco", "javascript", "npmjs.org", "@scope/evil", "pkg:npm/%40scope/evil", true},
		{"pypi eco", "python", "pypi.org", "Mailconfirmer", "pkg:pypi/mailconfirmer", true},

		// Browser / editor extensions → spec types.
		{"chrome", "chrome", "google.com", "khkimiladblfhhmefghkpkoikghmdddf", "pkg:chrome-extension/khkimiladblfhhmefghkpkoikghmdddf", true},
		{"vscode marketplace", "vscode", "vsassets.io", "saoudrizwan.claude-dev", "pkg:vscode-extension/saoudrizwan/claude-dev", true},
		{"openvsx by domain", "vscode", "open-vsx.org", "jinryx/crontally", "pkg:vscode-extension/jinryx/crontally?repository_url=https:%2F%2Fopen-vsx.org", true},

		// Invented types where the spec defines none.
		{"firefox", "firefox", "mozilla.org", "velobench-shop-essentials", "pkg:firefox/velobench-shop-essentials", true},
		{"wordpress", "wordpress", "wordpress.org", "generate-security-txt", "pkg:wordpress/generate-security-txt", true},

		// Distros → spec deb/rpm/apk/alpm with distro namespace, from the ecosystem.
		{"debian eco", "debian", "debian.org", "libatopology2t64", "pkg:deb/debian/libatopology2t64", true},
		{"fedora eco", "fedora", "fedoraproject.org", "atari800", "pkg:rpm/fedora/atari800", true},
		{"arch eco", "arch", "archlinux.org", "franki-os-git", "pkg:alpm/arch/franki-os-git", true},
		// AUR → its own alpm namespace, distinguishing it from the official repos.
		{"aur eco", "aur", "archlinux.org", "bamboo-end-store-bin", "pkg:alpm/aur/bamboo-end-store-bin", true},
		{"wolfi eco", "wolfi", "wolfi.dev", "py3.11-jupyterlab-bin", "pkg:apk/wolfi/py3.11-jupyterlab-bin", true},

		// Mislabelled ecosystem ("linux"/"macos") recovered from the domain.
		{"mislabel linux->arch", "linux", "archlinux.org", "podman", "pkg:alpm/arch/podman", true},
		{"mislabel macos->debian", "macos", "debian.org", "nvi", "pkg:deb/debian/nvi", true},

		// GitHub-hosted code: every label converges on pkg:github/owner/repo,
		// lowercased. Identity requires exactly owner/repo — anything else
		// emits nothing rather than a coordinate for the wrong repo.
		{"github repo eco", "github_repo", "github.com", "EvilOrg/BadRepo", "pkg:github/evilorg/badrepo", true},
		{"github actions eco", "github_actions", "github.com", "actions/checkout", "pkg:github/actions/checkout", true},
		{"github release eco", "github_release", "github.com", "owner/tool", "pkg:github/owner/tool", true},
		{"github by domain", "agent", "github.com", "owner/skill-repo", "pkg:github/owner/skill-repo", true},
		{"github bare name", "github_repo", "github.com", "norepo", "", false},
		{"github extra segments", "github_repo", "github.com", "a/b/c", "", false},

		// A repository on any other forge: pkg:git/<host>/<path>, the host
		// lowercased and the path as the forge spells it.
		{"gitlab repo", "git_repo", "gitlab.com", "GitLab.com/smartpay993/Demo", "pkg:git/gitlab.com/smartpay993/Demo", true},
		{"gitlab subgroup", "git_repo", "gitlab.com", "gitlab.com/group/sub/project", "pkg:git/gitlab.com/group/sub/project", true},
		{"sourcehut", "git_repo", "sr.ht", "git.sr.ht/~sircmpwn/scdoc", "pkg:git/git.sr.ht/~sircmpwn/scdoc", true},
		{"git no owner", "git_repo", "codeberg.org", "codeberg.org/repo", "", false},
		{"git no host", "git_repo", "", "owner/repo/x", "", false},
		{"git dot segment", "git_repo", "gitlab.com", "gitlab.com/owner/../repo", "", false},

		// Container images → the ratified pkg:oci type: bare image name,
		// registry path on the repository_url qualifier (slashes
		// percent-encoded per the standard), Docker Hub implied for host-less
		// refs.
		{"oci ghcr ref", "oci", "docker.com", "ghcr.io/EvilOrg/BadImg", "pkg:oci/badimg?repository_url=ghcr.io%2Fevilorg%2Fbadimg", true},
		{"docker bare image", "docker", "docker.com", "nginx", "pkg:oci/nginx?repository_url=docker.io%2Flibrary%2Fnginx", true},
		{"docker namespaced image", "docker", "docker.com", "library/nginx", "pkg:oci/nginx?repository_url=docker.io%2Flibrary%2Fnginx", true},

		// Agent skills: ClawHub is its own registry; a skills.sh skill is its
		// backing GitHub repo (owner/repo[/skill] → the repo identity).
		{"clawhub owned slug", "clawhub", "clawhub.ai", "Owner/Cool-Skill", "pkg:clawhub/owner/cool-skill", true},
		{"clawhub bare slug", "clawhub", "clawhub.ai", "coolskill", "pkg:clawhub/coolskill", true},
		{"skills.sh three segments", "skills_sh", "skills.sh", "Owner/Repo/skill-name", "pkg:github/owner/repo", true},
		{"skills.sh two segments", "skills_sh", "skills.sh", "owner/repo", "pkg:github/owner/repo", true},
		{"skills.sh hosted skill", "skills_sh", "skills.sh", "site/Docs.Example.com/Deploy", "pkg:agent-skill/docs.example.com/Deploy", true},
		{"skills.sh host alone", "skills_sh", "skills.sh", "site/docs.example.com", "", false},
		{"skills.sh bare name", "skills_sh", "skills.sh", "norepo", "", false},
		// An agent plugin is the GitHub repo its marketplace pins.
		{"agent plugin repo", "agent_plugins", "github.com", "Owner/Plugins", "pkg:github/owner/plugins", true},
		{"agent plugin bare name", "agent_plugins", "github.com", "norepo", "", false},

		// Plugin registries of ML apps: a ComfyUI node id is a single global
		// segment; a Dify plugin is org/name.
		{"comfyui node", "comfyui", "comfy.org", "comfyui-loopstrip", "pkg:comfyui/comfyui-loopstrip", true},
		{"comfyui by domain", "", "comfy.org", "SugarCubes", "pkg:comfyui/SugarCubes", true},
		{"dify plugin", "dify", "dify.ai", "Fr3on/eval-loop", "pkg:dify/fr3on/eval-loop", true},
		{"dify bare name", "dify", "dify.ai", "eval-loop", "", false},

		// Terraform providers: exactly namespace/type, lowercased.
		{"terraform eco", "terraform", "terraform.io", "Kreuzwerker/Docker", "pkg:terraform/kreuzwerker/docker", true},
		{"terraform by domain", "", "terraform.io", "hashicorp/aws", "pkg:terraform/hashicorp/aws", true},
		{"terraform bare type", "terraform", "terraform.io", "docker", "", false},
		{"terraform extra segments", "terraform", "terraform.io", "a/b/c", "", false},

		// Nothing resolvable → empty, never a wrong PURL.
		{"junk no domain", "datasets", "", "something", "", false},
		{"empty name", "python", "pypi.org", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := SourcePURLIdentity(tc.eco, tc.domain, tc.pkg)
			if ok != tc.wantOK {
				t.Fatalf("SourcePURLIdentity(%q,%q,%q) ok = %v, want %v", tc.eco, tc.domain, tc.pkg, ok, tc.wantOK)
			}
			if got != tc.want {
				t.Errorf("SourcePURLIdentity(%q,%q,%q) = %q, want %q", tc.eco, tc.domain, tc.pkg, got, tc.want)
			}
		})
	}
}

func TestSourcePURL(t *testing.T) {
	cases := []struct {
		name                            string
		eco, domain, pkg, version, arch string
		want                            string
		wantOK                          bool
	}{
		// Versioned across families: language, distro, and an extension. Empty
		// version yields the bare identity.
		{"npm versioned", "npm", "npmjs.org", "lodash", "4.17.21", "", "pkg:npm/lodash@4.17.21", true},
		{"aur versioned", "aur", "archlinux.org", "bamboo-end-store-bin", "1.2.2-1", "", "pkg:alpm/aur/bamboo-end-store-bin@1.2.2-1", true},
		{"openvsx versioned", "vscode", "open-vsx.org", "jinryx/crontally", "1.0.3", "", "pkg:vscode-extension/jinryx/crontally@1.0.3?repository_url=https:%2F%2Fopen-vsx.org", true},
		{"aur no version", "aur", "archlinux.org", "yay", "", "", "pkg:alpm/aur/yay", true},
		// Case-insensitive types (deb/apk/alpm) lowercase the name per spec; rpm is
		// case-sensitive and keeps it.
		{"alpm lowercases name", "aur", "archlinux.org", "Foo-Bar", "1.0-1", "", "pkg:alpm/aur/foo-bar@1.0-1", true},
		{"deb lowercases name", "debian", "debian.org", "LibFoo", "1.0", "", "pkg:deb/debian/libfoo@1.0", true},
		{"rpm preserves case", "fedora", "fedoraproject.org", "LibFoo", "1.0", "", "pkg:rpm/fedora/LibFoo@1.0", true},

		// The artifact architecture rides in as the spec's `arch` qualifier on
		// the distro types that define it; other types ignore it.
		{"rpm with arch", "fedora", "fedoraproject.org", "curl", "7.50.3-1.fc25", "i386", "pkg:rpm/fedora/curl@7.50.3-1.fc25?arch=i386", true},
		{"deb with arch", "debian", "debian.org", "curl", "7.50.3-1", "amd64", "pkg:deb/debian/curl@7.50.3-1?arch=amd64", true},
		{"alpm with arch", "arch", "archlinux.org", "pacman", "6.0.1-1", "x86_64", "pkg:alpm/arch/pacman@6.0.1-1?arch=x86_64", true},
		{"aur with arch", "aur", "archlinux.org", "yay", "12.3.0-1", "x86_64", "pkg:alpm/aur/yay@12.3.0-1?arch=x86_64", true},
		{"npm ignores arch", "npm", "npmjs.org", "lodash", "4.17.21", "x64", "pkg:npm/lodash@4.17.21", true},
		// An epoch-carrying version keeps its ':' literal, per the spec's
		// canonical test vectors ("containers-common@1:0.47.4-4").
		{"alpm epoch version", "aur", "archlinux.org", "containers-common", "1:0.47.4-4", "x86_64", "pkg:alpm/aur/containers-common@1:0.47.4-4?arch=x86_64", true},

		// Language normalization: scoped npm percent-encodes the @; pypi lowercases
		// and dashes underscores; composer lowercases vendor/name.
		{"npm scoped", "npm", "", "@babel/core", "7.24.0", "", "pkg:npm/%40babel/core@7.24.0", true},
		{"pypi normalizes", "pypi", "", "ruamel_yaml", "0.18.6", "", "pkg:pypi/ruamel-yaml@0.18.6", true},
		// Full PEP 503: dots are separators too, and runs collapse — matching
		// filefacts' manifest parser, so a requirements.txt spelling and a
		// download-derived spelling of one project share a key.
		{"pypi dotted", "pypi", "", "ruamel.yaml", "0.18.6", "", "pkg:pypi/ruamel-yaml@0.18.6", true},
		{"pypi separator runs", "pypi", "", "backports__zoneinfo", "1.0", "", "pkg:pypi/backports-zoneinfo@1.0", true},
		{"composer lowercased", "packagist", "", "Symfony/Console", "6.4.0", "", "pkg:composer/symfony/console@6.4.0", true},
		// huggingface keeps owner/model and is case-sensitive.
		{"huggingface", "huggingface", "", "microsoft/resnet-50", "main", "", "pkg:huggingface/microsoft/resnet-50@main", true},
		// ollama keeps namespace/model; library models and deeper paths have none.
		{"ollama", "ollama", "", "timdedid/qwen3-1.7b-cyber", "8448ae895fa7", "", "pkg:ollama/timdedid/qwen3-1.7b-cyber@8448ae895fa7", true},
		{"ollama by domain", "", "ollama.com", "timdedid/qwen3-1.7b-cyber", "", "", "pkg:ollama/timdedid/qwen3-1.7b-cyber", true},
		{"ollama library", "ollama", "", "library/qwen3", "latest", "", "", false},
		{"ollama bare", "ollama", "", "qwen3", "", "", "", false},

		// Runtime/language aliases resolve to their dominant registry.
		{"lang ruby", "ruby", "", "rails", "7.1.3", "", "pkg:gem/rails@7.1.3", true},
		{"lang rust", "rust", "", "serde", "1.0.0", "", "pkg:cargo/serde@1.0.0", true},
		{"lang java", "java", "", "org.apache:commons", "1.0", "", "pkg:maven/org.apache/commons@1.0", true},
		{"lang php", "php", "", "symfony/console", "6.4.0", "", "pkg:composer/symfony/console@6.4.0", true},

		// pkg:oci per spec: version carries only the sha256:… digest (':'
		// literal); a mutable tag rides the tag qualifier, sorted after
		// repository_url; the repository path percent-encodes its slashes.
		{
			"oci digest version", "oci", "docker.com", "ghcr.io/owner/img", "sha256:244fd47e07d10", "",
			"pkg:oci/img@sha256:244fd47e07d10?repository_url=ghcr.io%2Fowner%2Fimg", true,
		},
		{
			"oci tag version", "docker", "docker.com", "nginx", "1.25-alpine", "",
			"pkg:oci/nginx?repository_url=docker.io%2Flibrary%2Fnginx&tag=1.25-alpine", true,
		},
		// GitHub versions are commits or tags, passed through opaquely.
		{
			"github versioned", "github_repo", "github.com", "EvilOrg/BadRepo", "244fd47", "",
			"pkg:github/evilorg/badrepo@244fd47", true,
		},
		{
			"git versioned", "git_repo", "gitlab.com", "gitlab.com/da-nishi/pet-shop", "b5c899235f282774e2e5734fe5c1cd0bcb97adee", "",
			"pkg:git/gitlab.com/da-nishi/pet-shop@b5c899235f282774e2e5734fe5c1cd0bcb97adee", true,
		},

		// Malformed coordinate for the type → no PURL.
		{"maven missing group", "maven", "", "commons-lang3", "3.14.0", "", "", false},
		{"composer missing vendor", "packagist", "", "console", "6.4.0", "", "", false},

		{"junk", "datasets", "", "x", "1.0", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := SourcePURL(tc.eco, tc.domain, tc.pkg, tc.version, tc.arch)
			if ok != tc.wantOK {
				t.Fatalf("SourcePURL(%q,%q,%q,%q) ok = %v, want %v", tc.eco, tc.domain, tc.pkg, tc.version, ok, tc.wantOK)
			}
			if got != tc.want {
				t.Errorf("SourcePURL(%q,%q,%q,%q) = %q, want %q", tc.eco, tc.domain, tc.pkg, tc.version, got, tc.want)
			}
			// Generation emits canonical form: canonicalizing it is a no-op.
			if got != "" {
				if c := CanonicalizePURL(got); c != got {
					t.Errorf("SourcePURL output %q is not canonical (CanonicalizePURL → %q)", got, c)
				}
			}
		})
	}
}

// storePURLs is the PURL each store forager collects from gives its packages:
// one store, one type, whoever asks.
var storePURLs = []struct{ store, name, version, want string }{
	{"appflare", "rdyrct", "1.0.0", "pkg:appflare/rdyrct@1.0.0"},
	{"aqua", "mozilla/sccache", "v0.21.0", "pkg:aqua/mozilla/sccache@v0.21.0"},
	{"asdf", "nodejs", "", "pkg:asdf/nodejs"},
	{"chocolatey", "git", "2.52.0", "pkg:chocolatey/git@2.52.0"},
	{"cursor", "anthropic.claude-code", "2.1.313", "pkg:vscode-extension/anthropic/claude-code@2.1.313?repository_url=https:%2F%2Fmarketplace.cursorapi.com"},
	{"clojars", "ring/ring-core", "1.9.0", "pkg:clojars/ring/ring-core@1.9.0"},
	{"clojars", "ring/ring", "1.9.0", "pkg:clojars/ring@1.9.0"},
	{"clojars", "ring", "1.9.0", "pkg:clojars/ring@1.9.0"},
	{"edge", "odfafepnkmbhccpbejgmiehpchacaeak", "", "pkg:edge-extension/odfafepnkmbhccpbejgmiehpchacaeak"},
	{"guru", "app-misc/ani-cli", "1.3.0", "pkg:ebuild/app-misc/ani-cli@1.3.0"},
	{"hackage", "aeson", "2.1.0.0", "pkg:hackage/aeson@2.1.0.0"},
	{"homebrew", "wget", "1.25.0", "pkg:brew/wget@1.25.0"},
	{"homebrew", "python@3.13", "3.13.1", "pkg:brew/python%403.13@3.13.1"},
	{"homebrew_cask", "firefox", "162.0", "pkg:brew/homebrew/cask/firefox@162.0"},
	{"luarocks", "lua-resty-http", "0.17.2-0", "pkg:luarocks/lua-resty-http@0.17.2-0"},
	{"luarocks", "Hisham/LuaFileSystem", "1.8.0-1", "pkg:luarocks/hisham/luafilesystem@1.8.0-1"},
	{"macports", "git", "2.56.1", "pkg:macports/git@2.56.1"},
	{"macupdate", "Carbon Copy Cloner", "7.1", "pkg:macupdate/Carbon%20Copy%20Cloner@7.1"},
	{"nixpkgs", "python3Packages.requests", "2.32.5", "pkg:nix/nixpkgs/python3Packages.requests@2.32.5"},
	{"terraform_modules", "terraform-aws-modules/vpc/aws", "5.16.0", "pkg:terraform-module/terraform-aws-modules/vpc/aws@5.16.0"},
	{"opentofu", "hashicorp/aws", "6.75.0", "pkg:opentofu/hashicorp/aws@6.75.0"},
	{"opentofu", "terraform-aws-modules/vpc/aws", "5.16.0", "pkg:opentofu/terraform-aws-modules/vpc/aws@5.16.0"},
	{"pulumi", "aws", "7.58.0", "pkg:pulumi/aws@7.58.0"},
	{"ansible_galaxy", "community.general", "9.5.0", "pkg:ansible/community/general@9.5.0"},
	{"openbsd", "curl", "8.10.1", "pkg:openbsd/curl@8.10.1"},
	{"openbsd", "curl-8.10.1", "", "pkg:openbsd/curl@8.10.1"},
	{"openbsd", "ttyp0-2.1p1-nbs", "", "pkg:openbsd/ttyp0@2.1p1-nbs"},
	{"portableapps", "7-zip-portable", "25.01", "pkg:portableapps/7-zip-portable@25.01"},
	{"powershell_gallery", "Pester", "5.7.1", "pkg:powershell/Pester@5.7.1"},
	{"scoop", "7zip", "25.01", "pkg:scoop/7zip@25.01"},
	{"winget", "Microsoft.PowerToys", "0.96.0", "pkg:winget/Microsoft.PowerToys@0.96.0"},
}

func TestStorePURLs(t *testing.T) {
	for _, tt := range storePURLs {
		// The host that served the bytes does not change whose they are.
		for _, domain := range []string{"", "github.com"} {
			got, ok := SourcePURL(tt.store, domain, tt.name, tt.version, "")
			if !ok || got != tt.want {
				t.Errorf("SourcePURL(%s, %q, %s) = %q, %v; want %q", tt.store, domain, tt.name, got, ok, tt.want)
			}
		}
		if got := CanonicalizePURL(tt.want); got != tt.want {
			t.Errorf("%s: %s is not canonical: %s", tt.store, tt.want, got)
		}
	}
	// A port is its category and name, however many parts; a package is its name.
	for _, tt := range []struct{ store, domain, name, want string }{
		{"freebsd_source", "freebsd.org", "games/zoom", "pkg:freebsd/games/zoom"},
		{"freebsd", "freebsd.org", "zoom", "pkg:freebsd/zoom"},
		{"netbsd_source", "netbsd.org", "lang/go", "pkg:netbsd/lang/go"},
		{"openbsd_source", "openbsd.org", "lang/python/3", "pkg:openbsd/lang/python/3"},
		{"openbsd_source", "openbsd.org", "devel/libsigc++-2", "pkg:openbsd/devel/libsigc%2B%2B-2"},
		{"homebrew", "brew.sh", "some-org/tap/wget", "pkg:brew/some-org/tap/wget"},
	} {
		if got, ok := SourcePURL(tt.store, tt.domain, tt.name, "", ""); !ok || got != tt.want {
			t.Errorf("SourcePURL(%s, %s) = %q, %v; want %q", tt.store, tt.name, got, ok, tt.want)
		}
	}
	// A name its store could not have names nothing, rather than its last part.
	for _, tt := range []struct{ store, name string }{
		{"conda", "channel/numpy"},
		{"cran", "x/ggplot2"},
		{"rubygems", "x/rails"},
		{"crates", "x/serde"},
		{"nuget", "x/Newtonsoft.Json"},
		{"hackage", "x/aeson"},
		{"pub", "x/http"},
		{"snap", "a//b"},
		{"snap", "/b"},
		{"ollama", "a/b@1"},
		{"ollama", "a/b?x"},
		{"guru", "a/b@1"},
		{"aqua", "a/b#x"},
		{"chrome", "not-an-extension-id"},
		{"cpan", "URI::PackageURL"},
	} {
		if got, ok := SourcePURL(tt.store, "", tt.name, "1", ""); ok {
			t.Errorf("SourcePURL(%s, %q) = %q, want none", tt.store, tt.name, got)
		}
	}
	// Half a two-part name is no name.
	for _, store := range []string{"guru", "aqua"} {
		for _, name := range []string{"", "x", "x/", "/x", "a/b/c"} {
			if got, ok := SourcePURL(store, "github.com", name, "1", ""); ok {
				t.Errorf("SourcePURL(%s, %q) = %q, want none", store, name, got)
			}
		}
	}
}

// Another name for a type folds onto it, onto something no alias names, so
// one pass is enough.
func TestTypeAliases(t *testing.T) {
	for name, alias := range typeAliases {
		if _, again := typeAliases[alias.typ]; again {
			t.Errorf("%s folds onto %s, itself an alias", name, alias.typ)
		}
	}
	for in, want := range map[string]string{
		"pkg:homebrew/wget@1.25.0":                   "pkg:brew/wget@1.25.0",
		"pkg:homebrew-cask/Firefox@162.0":            "pkg:brew/homebrew/cask/firefox@162.0",
		"pkg:cask/firefox":                           "pkg:brew/homebrew/cask/firefox",
		"pkg:nixpkgs/jq@1.8.2":                       "pkg:nix/nixpkgs/jq@1.8.2",
		"pkg:nix/Nixpkgs/jq@1.8.2":                   "pkg:nix/nixpkgs/jq@1.8.2",
		"pkg:ansible-galaxy/Community/General@9.5.0": "pkg:ansible/community/general@9.5.0",
		"pkg:galaxy/community/general@9.5.0":         "pkg:ansible/community/general@9.5.0",
		"pkg:terraform-modules/Org/Mod/AWS@1.0.0":    "pkg:terraform-module/org/mod/aws@1.0.0",
		"pkg:tofu/HashiCorp/AWS@6.75.0":              "pkg:opentofu/hashicorp/aws@6.75.0",
		"pkg:pulumi/AWS@7.58.0":                      "pkg:pulumi/aws@7.58.0",
		"pkg:virtual/compiler/C-Plus-Plus@2014":      "pkg:virtual/compiler/c-plus-plus@2014",
		"pkg:gentoo/app-misc/ani-cli@1.3.0":          "pkg:ebuild/app-misc/ani-cli@1.3.0",
		"pkg:portage/app-misc/ani-cli@1.3.0":         "pkg:ebuild/app-misc/ani-cli@1.3.0",
		"pkg:PSGallery/Pester@5.7.1":                 "pkg:powershell/Pester@5.7.1",
		"pkg:wordpress-plugin/akismet":               "pkg:wordpress/akismet",
		"pkg:go/github.com/google/uuid":              "pkg:golang/github.com/google/uuid",
		"pkg:pip/Ruamel.Yaml":                        "pkg:pypi/ruamel-yaml",
		"pkg:cursor/Anthropic/claude-code":           "pkg:vscode-extension/anthropic/claude-code?repository_url=https:%2F%2Fmarketplace.cursorapi.com",
		// An OpenBSD file name holds the version; a package name does not.
		"pkg:openbsd/vegeta-12.13.0":                 "pkg:openbsd/vegeta@12.13.0",
		"pkg:openbsd/vegeta-12.13.0@12.13.0":         "pkg:openbsd/vegeta@12.13.0",
		"pkg:openbsd/rtl_433-25.12":                  "pkg:openbsd/rtl_433@25.12",
		"pkg:openbsd/libsigc++-3.6.0?arch=amd64":     "pkg:openbsd/libsigc%2B%2B@3.6.0?arch=amd64",
		"pkg:openbsd/firefox-esr-i18n-en-GB-153.9.0": "pkg:openbsd/firefox-esr-i18n-en-GB@153.9.0",
		"pkg:openbsd/bash-completion":                "pkg:openbsd/bash-completion",
		"pkg:netbsd/foo-2":                           "pkg:netbsd/foo-2",
		// No category, no ebuild: left as it was written.
		"pkg:gentoo/ani-cli": "pkg:gentoo/ani-cli",
	} {
		if got := CanonicalizePURL(in); got != want {
			t.Errorf("CanonicalizePURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonicalizePURL(t *testing.T) {
	cases := []struct{ in, want string }{
		// Legacy fletch spellings fold onto the spec form.
		{"pkg:chrome/khkimiladblfhhmefghkpkoikghmdddf", "pkg:chrome-extension/khkimiladblfhhmefghkpkoikghmdddf"},
		{"pkg:chrome/khkimiladblfhhmefghkpkoikghmdddf@1.2.3", "pkg:chrome-extension/khkimiladblfhhmefghkpkoikghmdddf@1.2.3"},
		{"pkg:vscode/saoudrizwan/claude-dev", "pkg:vscode-extension/saoudrizwan/claude-dev"},
		{"pkg:openvsx/jinryx/crontally", "pkg:vscode-extension/jinryx/crontally?repository_url=https:%2F%2Fopen-vsx.org"},
		{"pkg:openvsx/jinryx/crontally@1.0.3", "pkg:vscode-extension/jinryx/crontally@1.0.3?repository_url=https:%2F%2Fopen-vsx.org"},
		{"pkg:debian/curl", "pkg:deb/debian/curl"},
		{"pkg:arch/pacman@6.0", "pkg:alpm/arch/pacman@6.0"},
		{"pkg:fedora/curl", "pkg:rpm/fedora/curl"},

		// The purl-spec rpm examples: an already-canonical purl passes through;
		// a namespace-less one recovers its vendor from the distro qualifier
		// (the spec's rpm note: the repository is implied by `distro`). The
		// vendor namespace is case-insensitive and lowercased; a distro value
		// that names no vendor we model (a bare deb codename) never recovers.
		{"pkg:rpm/fedora/curl@7.50.3-1.fc25?arch=i386&distro=fedora-25", "pkg:rpm/fedora/curl@7.50.3-1.fc25?arch=i386&distro=fedora-25"},
		{"pkg:rpm/centerim@4.22.10-1.el6?arch=i686&epoch=1&distro=fedora-25", "pkg:rpm/fedora/centerim@4.22.10-1.el6?arch=i686&distro=fedora-25&epoch=1"},
		{"pkg:rpm/Fedora/curl@1.0", "pkg:rpm/fedora/curl@1.0"},
		{"pkg:deb/curl@7.50.3-1?arch=i386&distro=jessie", "pkg:deb/curl@7.50.3-1?arch=i386&distro=jessie"},
		{"pkg:deb/curl@7.50.3-1?arch=amd64&distro=ubuntu-22.04", "pkg:deb/ubuntu/curl@7.50.3-1?arch=amd64&distro=ubuntu-22.04"},
		{"pkg:alpine/musl", "pkg:apk/alpine/musl"},

		// Only a repository_url whose host IS the AUR folds onto the aur
		// namespace. A URL that merely mentions it (in its path, as a host
		// prefix, or as userinfo) keeps its qualifier, so a foreign package
		// can never share the genuine AUR package's key.
		{"pkg:alpm/arch/yay?repository_url=https://aur.archlinux.org", "pkg:alpm/aur/yay"},
		{"pkg:alpm/arch/foo?repository_url=HTTPS://AUR.ARCHLINUX.ORG", "pkg:alpm/aur/foo"},
		{"pkg:alpm/arch/foo?repository_url=https://evil.example/aur.archlinux.org", "pkg:alpm/arch/foo?repository_url=https:%2F%2Fevil.example%2Faur.archlinux.org"},
		{"pkg:alpm/arch/foo?repository_url=https://aur.archlinux.org.evil.example", "pkg:alpm/arch/foo?repository_url=https:%2F%2Faur.archlinux.org.evil.example"},
		{"pkg:alpm/arch/foo?repository_url=https://aur.archlinux.org@evil.example", "pkg:alpm/arch/foo?repository_url=https:%2F%2Faur.archlinux.org%40evil.example"},

		// A version misplaced after a bare-origin repository_url is moved back;
		// a trailing "@…" anywhere else is part of the qualifier value.
		{"pkg:alpm/aur/yay?repository_url=https://aur.archlinux.org@1.2-1", "pkg:alpm/aur/yay@1.2-1"},
		{"pkg:alpm/aur/yay@1.0.0?repository_url=https://aur.archlinux.org@1.2-1", "pkg:alpm/aur/yay@1.0.0?repository_url=https:%2F%2Faur.archlinux.org%401.2-1"},

		// A leading '@' opens a scope for every type, not only npm, and an
		// unclosed one names no package.
		{"pkg:composer/@scope/pkg", "pkg:composer/%40scope/pkg"},
		{"pkg:npm/@1.0.0?repository_url=https://aur.archlinux.org@1.2-1", "pkg:npm/@1.0.0?repository_url=https://aur.archlinux.org@1.2-1"},

		// Terraform provider addresses are case-insensitive; the version is not.
		{"pkg:terraform/Kreuzwerker/Docker@3.0.2-RC1", "pkg:terraform/kreuzwerker/docker@3.0.2-RC1"},
		// No namespace is no provider address, so there is no canonical form.
		{"pkg:terraform/docker@3.0.2", "pkg:terraform/docker@3.0.2"},

		// A Go module whose path is a single segment has no namespace to give.
		// The spec calls golang's namespace required; purlNamespaceRequirement
		// says why this project does not, and fletch agrees.
		{"pkg:golang/tailscale.com@v1.102.3", "pkg:golang/tailscale.com@v1.102.3"},
		{"pkg:golang/goji.io@v2.0.0%2Bincompatible", "pkg:golang/goji.io@v2.0.0%2Bincompatible"},

		// All AUR spellings fold onto the aur-namespace form: the bare legacy
		// type, and the vendor-plus-qualifier form we generated before (its
		// repository_url qualifier is dropped; others are kept).
		{"pkg:aur/yay", "pkg:alpm/aur/yay"},
		{"pkg:aur/yay@12.0.0-1", "pkg:alpm/aur/yay@12.0.0-1"},
		{"pkg:aur/yay?repository_url=https://aur.archlinux.org", "pkg:alpm/aur/yay"},
		{"pkg:alpm/aur/bamboo-end-store-bin@1.2.2-1", "pkg:alpm/aur/bamboo-end-store-bin@1.2.2-1"},
		{"pkg:alpm/aur/Foo-Bar", "pkg:alpm/aur/foo-bar"},
		{"pkg:alpm/arch/yay@12.0.0-1?repository_url=https://aur.archlinux.org", "pkg:alpm/aur/yay@12.0.0-1"},
		{"pkg:alpm/arch/yay@12.3.0-1?arch=x86_64&repository_url=https://aur.archlinux.org", "pkg:alpm/aur/yay@12.3.0-1?arch=x86_64"},

		// The non-spec "?qualifiers@version" ordering older exports composed
		// (purl_base || '@' || version onto a qualifier-bearing base) is
		// repaired to the spec "@version?qualifiers" order — and an AUR
		// repository_url folds onto the aur namespace in the same pass.
		{
			"pkg:alpm/arch/claude-desktop-hardened-bin?repository_url=https://aur.archlinux.org@1.20186.0-1",
			"pkg:alpm/aur/claude-desktop-hardened-bin@1.20186.0-1",
		},
		{
			"pkg:vscode-extension/pub/name?repository_url=https://open-vsx.org@1.0.3",
			"pkg:vscode-extension/pub/name@1.0.3?repository_url=https:%2F%2Fopen-vsx.org",
		},
		// A qualifier value containing '@' (URL userinfo) is not a version, and
		// a repository_url naming something other than the AUR is kept.
		{
			"pkg:alpm/arch/yay?repository_url=https://user@example.com/repo",
			"pkg:alpm/arch/yay?repository_url=https:%2F%2Fuser%40example.com%2Frepo",
		},

		// The scheme and type are case-insensitive per spec, and pasted input
		// arrives padded: both fold, for remapped and unremapped types alike.
		{"PKG:NPM/Left-Pad@1.3.0", "pkg:npm/Left-Pad@1.3.0"},

		// PyPI folds per PEP 503; composer lowercases; npm never folds
		// (legacy mixed-case names are grandfathered and distinct).
		{"pkg:pypi/Ruamel.Yaml@0.18.6", "pkg:pypi/ruamel-yaml@0.18.6"},
		{"pkg:composer/Symfony/Console@6.4.0", "pkg:composer/symfony/console@6.4.0"},
		// A repository is case-insensitive; a tag is not, and a commit is hex.
		{"pkg:github/ZLedgerIaC/IaC", "pkg:github/zledgeriac/iac"},
		{"pkg:GitHub/EvilOrg/BadRepo@v1.0-RC1", "pkg:github/evilorg/badrepo@v1.0-RC1"},
		{"pkg:bitbucket/Owner/Repo@ABC", "pkg:bitbucket/owner/repo@ABC"},
		{"pkg:CHROME/KHKIMILADBLFHHMEFGHKPKOIKGHMDDDF", "pkg:chrome-extension/khkimiladblfhhmefghkpkoikghmdddf"},
		{"  pkg:npm/lodash@1.0.0  ", "pkg:npm/lodash@1.0.0"},
		{"pkg:RPM/Fedora/curl@1.0", "pkg:rpm/fedora/curl@1.0"},

		// An npm scope's leading '@' is part of the name, not the version
		// separator. Read as a separator it left an empty coordinate, and the
		// degenerate guard then passed the input through — so a scoped package
		// kept whichever spelling it arrived in while renderPURL emitted the
		// escaped form, giving one package two purl_base keys. Both spellings
		// now fold onto the escaped one, which is the spec's canonical form
		// and what this package already generates.
		{"pkg:npm/@babel/core@7.24.0", "pkg:npm/%40babel/core@7.24.0"},
		{"pkg:npm/%40babel/core@7.24.0", "pkg:npm/%40babel/core@7.24.0"},
		{"pkg:npm/@scope/name", "pkg:npm/%40scope/name"},
		{"pkg:npm/@scope/name@1.0.0?arch=x64", "pkg:npm/%40scope/name@1.0.0?arch=x64"},
		// The sigil is a scope only when a '/' closes it. These name nothing,
		// so they stay degenerate and pass through untouched.
		{"pkg:npm/@1.0.0", "pkg:npm/@1.0.0"},
		{"pkg:npm/@1.0.0?repository_url=https://x/y", "pkg:npm/@1.0.0?repository_url=https://x/y"},
		{"pkg:npm/@", "pkg:npm/@"},

		// Already-canonical or unremapped types pass through untouched.
		{"pkg:npm/lodash@1.0.0", "pkg:npm/lodash@1.0.0"},
		{"pkg:alpm/arch/pacman@6.0.1-1?arch=x86_64", "pkg:alpm/arch/pacman@6.0.1-1?arch=x86_64"},
		{"pkg:chrome-extension/khkimiladblfhhmefghkpkoikghmdddf", "pkg:chrome-extension/khkimiladblfhhmefghkpkoikghmdddf"},
		{"pkg:vscode-extension/pub/name?repository_url=https://open-vsx.org", "pkg:vscode-extension/pub/name?repository_url=https:%2F%2Fopen-vsx.org"},
		{"not-a-purl", "not-a-purl"},
	}
	for _, tc := range cases {
		if got := CanonicalizePURL(tc.in); got != tc.want {
			t.Errorf("CanonicalizePURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
		// Idempotent: a canonical form is a fixed point, so a purl that passes
		// through more than once can never drift onto a second spelling.
		if again := CanonicalizePURL(tc.want); again != tc.want {
			t.Errorf("CanonicalizePURL(%q) = %q, not a fixed point", tc.want, again)
		}
	}
}

// The `canonicalize-purls` repair rewrites a stored samples.purl_base whenever
// VersionlessPURL(CanonicalizePURL(pb)) differs from it — see
// canonicalizePURLBasesPG, which computes exactly this per row. The repair
// itself is Postgres-only, so pin the decision it makes here: a legacy scoped
// spelling must move onto the canonical one, and the canonical one must be a
// fixed point or a resumable repair would rewrite the same rows forever.
func TestCanonicalizePURLBaseRewriteRule(t *testing.T) {
	rewrite := func(pb string) string { return VersionlessPURL(CanonicalizePURL(pb)) }

	// Rows stored before CanonicalizePURL folded the scope sigil: the literal
	// spelling passed through untouched, so these are the rows the repair has
	// to find and move.
	for _, tc := range []struct{ stored, want string }{
		{"pkg:npm/@zynkit/jwtbytes", "pkg:npm/%40zynkit/jwtbytes"},
		{"pkg:npm/@babel/core", "pkg:npm/%40babel/core"},
	} {
		got := rewrite(tc.stored)
		if got != tc.want {
			t.Errorf("rewrite(%q) = %q, want %q", tc.stored, got, tc.want)
		}
		if again := rewrite(got); again != got {
			t.Errorf("rewrite is not a fixed point: %q -> %q", got, again)
		}
	}

	// Rows already canonical must not be rewritten, or every run would churn
	// the whole table and re-key the sightings ledger for nothing.
	for _, pb := range []string{
		"pkg:npm/%40babel/core",
		"pkg:npm/left-pad",
		"pkg:alpm/aur/yay",
		"pkg:pypi/ruamel-yaml",
	} {
		if got := rewrite(pb); got != pb {
			t.Errorf("rewrite(%q) = %q, want unchanged", pb, got)
		}
	}
}
