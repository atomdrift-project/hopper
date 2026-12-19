package pkgparse

import "testing"

func TestParseFilename(t *testing.T) {
	tests := []struct {
		filename    string
		wantName    string
		wantVersion string
	}{
		// npm tarballs.
		{"lodash-4.17.21.tgz", "lodash", "4.17.21"},
		{"react-dom-18.0.0.tgz", "react-dom", "18.0.0"},
		{"react-18.0.0-rc.0.tgz", "react", "18.0.0-rc.0"},
		// pypi wheels and source tarballs.
		{"requests-2.31.0.tar.gz", "requests", "2.31.0"},
		// Wheels carry PEP 427 compatibility tags after the version. These cases
		// asserted the tags as PART of the version until 2026-09-08; that is the
		// file's name, not its release, and it made every wheel unmatchable
		// against an advisory's affected list. See TestWheelFilenameVersion.
		{"flask-3.1.3-py3-none-any.whl", "flask", "3.1.3"},
		{"pyyaml-6.0.3-cp310-cp310-macosx_10_13_x86_64.whl", "pyyaml", "6.0.3"},
		{"numpy-1.26.0-cp312-cp312-manylinux_2_17_x86_64.whl", "numpy", "1.26.0"},
		// jfrog pypi.
		{"hermes_px-0.0.4-py3-none-any.whl", "hermes_px", "0.0.4"},
		{"telnyx-4.93.0-py3-none-any.whl", "telnyx", "4.93.0"},
		// crates.io (versions can carry build metadata via "+").
		{"serde-1.0.193.crate", "serde", "1.0.193"},
		{"alasco-money-1.0.0.crate", "alasco-money", "1.0.0"},
		{"toml-1.0.6+spec-1.1.0.crate", "toml", "1.0.6+spec-1.1.0"},
		{"regex-automata-0.4.14.crate", "regex-automata", "0.4.14"},
		// rubygems.
		{"rails-7.0.4.gem", "rails", "7.0.4"},
		{"json-2.19.3.gem", "json", "2.19.3"},
		// nuget — both hyphen-version and dot-separated forms.
		{"Newtonsoft.Json-13.0.3.nupkg", "Newtonsoft.Json", "13.0.3"},
		{"Microsoft.Extensions.Http.Polly.10.0.5.nupkg", "Microsoft.Extensions.Http.Polly", "10.0.5"},
		{"System.Drawing.Common.10.0.5.nupkg", "System.Drawing.Common", "10.0.5"},
		// maven jar / clojars.
		{"junit-4.13.2.jar", "junit", "4.13.2"},
		{"ring-ring-headers-0.4.0.jar", "ring-ring-headers", "0.4.0"},
		// pub (dart).
		{"flutter_launcher_icons-0.14.4.tar.gz", "flutter_launcher_icons", "0.14.4"},
		{"google_fonts-8.0.2.tar.gz", "google_fonts", "8.0.2"},
		// hex (erlang/elixir) — bare .tar extension.
		{"makeup-1.2.1.tar", "makeup", "1.2.1"},
		{"jason-1.5.0-alpha.2.tar", "jason", "1.5.0-alpha.2"},
		// CRAN — underscore-separated tarball.
		{"devtools_2.5.2.tar.gz", "devtools", "2.5.2"},
		{"data.table_1.18.2.1.tar.gz", "data.table", "1.18.2.1"},
		// CPAN — hyphenated names with dotted versions.
		{"Template-Toolkit-3.102.tar.gz", "Template-Toolkit", "3.102"},
		{"Log-Log4perl-1.57.tar.gz", "Log-Log4perl", "1.57"},
		// hackage (haskell).
		{"bytestring-0.9.2.1.tar.gz", "bytestring", "0.9.2.1"},
		{"optparse-applicative-0.9.1.1.tar.gz", "optparse-applicative", "0.9.1.1"},
		// alpine/wolfi apk.
		{"zfs-2.4.1-r0.apk", "zfs", "2.4.1-r0"},
		{"ztunnel-1.29-compat-1.29.0-r0.apk", "ztunnel-1.29-compat", "1.29.0-r0"},
		{"zellij-fish-completion-0.43.1-r5.apk", "zellij-fish-completion", "0.43.1-r5"},
		// debian deb.
		{"wget_1.21.4-1ubuntu3_amd64.deb", "wget", "1.21.4-1ubuntu3"},
		// fedora rpm (binary and src).
		{"curl-8.0.0-1.fc40.x86_64.rpm", "curl", "8.0.0-1.fc40"},
		{"emacs-30.1-8.fc42.src.rpm", "emacs", "30.1-8.fc42"},
		{"qgis-3.42.1-2.fc42.aarch64.rpm", "qgis", "3.42.1-2.fc42"},
		// archlinux pkg.
		{"python-3.12.0-1-x86_64.pkg.tar.zst", "python", "3.12.0-1"},
		{"util-linux-2.42-1-x86_64.pkg.tar.zst", "util-linux", "2.42-1"},
		{"linux-lts-6.18.23-1-x86_64.pkg.tar.zst", "linux-lts", "6.18.23-1"},
		// conda packages.
		{"scikit-learn-1.8.0-py314hb68c362_0.conda", "scikit-learn", "1.8.0"},
		// vscode/openvsx vsix (publisher.extension-version).
		{"publisher.extension-1.0.0.vsix", "publisher.extension", "1.0.0"},
		{"vscode.debug-auto-launch-1.95.3.vsix", "vscode.debug-auto-launch", "1.95.3"},
		{"dranaven.flask-live-craft-0.1.4.vsix", "dranaven.flask-live-craft", "0.1.4"},
		{"Ericsson123.DarkThemed-1.0.0.vsix", "Ericsson123.DarkThemed", "1.0.0"},
		// portableapps installer (underscore separator).
		{"NotepadPPPortable_8.9.4.paf.exe", "NotepadPPPortable", "8.9.4"},
		{"FirefoxPortable_115.5.0.paf.exe", "FirefoxPortable", "115.5.0"},
		// golang module zips with v-prefix versions.
		{"github.com-jackc-pgx-v5-v5.9.1.zip", "github.com-jackc-pgx-v5", "v5.9.1"},
		{"github.com-gorilla-mux-v1.8.1.zip", "github.com-gorilla-mux", "v1.8.1"},
		{
			"github.com-glotchimo-discordgo-v0.0.0-20260608180630-ba495b2345c7.zip",
			"github.com-glotchimo-discordgo", "v0.0.0-20260608180630-ba495b2345c7",
		},
		// Disclosure-date-stamped dataset samples (Datadog malicious-packages
		// layout): the leading YYYY-MM-DD- is metadata, not the name. Without
		// stripping it these parsed as name "2026" (real hopper rows).
		{"2026-03-18-big-nunber-v5.0.5.zip", "big-nunber", "v5.0.5"},
		{"2026-03-20-archgate-win32-x64-v0.15.0.zip", "archgate-win32-x64", "v0.15.0"},
		{"2026-03-02-svg-content-validation-v1.0.8.zip", "svg-content-validation", "v1.0.8"},
		{"2026-03-21-react-autolink-text-v2.0.1.zip", "react-autolink-text", "v2.0.1"},
		// Version-like leading digits that are NOT dates stay part of the name.
		{"2020-vision-1.0.0.tgz", "2020-vision", "1.0.0"},
		// FTP-era source releases: pre-gzip compress spelling, dotted
		// separators, patchlevel versions — thirty-year-old real names.
		{"wuftpd-10.9.2.tgz", "wuftpd", "10.9.2"},
		{"sendmail-8.9.1.tgz", "sendmail", "8.9.1"},
		{"sendmail.8.9.1.tar.gz", "sendmail", "8.9.1"},
		{"apache_1.3.9.tar.gz", "apache", "1.3.9"},
		{"bind-4.9.5-P1.tar.gz", "bind", "4.9.5-P1"},
		{"ncompress-4.2.4.tar.Z", "ncompress", "4.2.4"},
		{"elm-2.5.8.tar.gz", "elm", "2.5.8"},
		{"mod.ssl-2.8.31-1.3.41.tar.gz", "mod.ssl", "2.8.31-1.3.41"},
		// docker image tarballs.
		{"docker.io_library_logstash_9.2.4.tar.xz", "docker.io_library_logstash", "9.2.4"},
		{"docker.io_library_memcached_1.6.40-alpine3.23.tar.xz", "docker.io_library_memcached", "1.6.40-alpine3.23"},
		// chrome extension crx (some have version, most are bare IDs).
		{"ublock-1.50.0.crx", "ublock", "1.50.0"},
		// Bare-ID files (no version) — correct outcome is empty.
		{"cjpalhdlnbpafiamejdnhcphjbkeiagm.crx", "", ""},
		{"git.nupkg", "", ""},
		{"MetaStealer.zip", "", ""},
		// SHA256-named files — no semantically meaningful split. The
		// parser sees a long hex string with no separator and returns
		// empty. The .jar extension form would technically match the
		// generic pattern via the digit-led suffix, but we accept that
		// case as cosmetically odd; what matters is the bare-SHA case
		// (most common) returns empty.
		{"60d11b7004c80ae17a900094bbddd0a92273167af2b15f7597b9749d1b5edaa2", "", ""},
		// Other no-shape inputs.
		{"evil.exe", "", ""},
		{"random_blob", "", ""},
		{"_unknown", "", ""},
		{"sha256-hashes.txt", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.filename, func(t *testing.T) {
			gotName, gotVersion, _ := ParseFilename(tt.filename)
			if gotName != tt.wantName || gotVersion != tt.wantVersion {
				t.Errorf("ParseFilename(%q) = (%q, %q), want (%q, %q)",
					tt.filename, gotName, gotVersion, tt.wantName, tt.wantVersion)
			}
		})
	}
}

func TestParseFilenameArch(t *testing.T) {
	cases := map[string]string{
		// deb/rpm/alpm filenames carry the architecture; it becomes the
		// purl-spec `arch` qualifier value.
		"wget_1.21.4-1ubuntu3_amd64.deb":     "amd64",
		"curl-8.0.0-1.fc40.x86_64.rpm":       "x86_64",
		"qgis-3.42.1-2.fc42.aarch64.rpm":     "aarch64",
		"kernel-6.10.0-1.fc41.src.rpm":       "src",
		"python-3.12.0-1-x86_64.pkg.tar.zst": "x86_64",
		"python-pip-21.0-1-any.pkg.tar.zst":  "any",
		// apk keeps arch in the repository path, not the filename.
		"zfs-2.4.1-r0.apk": "",
		// Non-distro formats have no arch.
		"lodash-4.17.21.tgz": "",
		"evil.exe":           "",
	}
	for filename, want := range cases {
		if _, _, got := ParseFilename(filename); got != want {
			t.Errorf("ParseFilename(%q) arch = %q, want %q", filename, got, want)
		}
	}
}

func TestVersionForName(t *testing.T) {
	tests := []struct {
		filename string
		name     string
		want     string
	}{
		// The 2026-07-10 regression: a digit-bearing scoped npm name. The joint
		// ParseFilename split yields version "01-1.0.0"; the name-anchored split
		// must recover "1.0.0".
		{"@kl-starfish-test-01-1.0.0.tgz", "@kl-starfish/test-01", "1.0.0"},
		// npm registry-native tarball (no scope in the filename).
		{"test-01-1.0.0.tgz", "@kl-starfish/test-01", "1.0.0"},
		// jsr.io layout: scope flattened with double underscore, "@" dropped.
		{"runforge__ai-0.1.0.tgz", "@runforge/ai", "0.1.0"},
		{"bearmetal__auth-0.0.4.tgz", "@bearmetal/auth", "0.0.4"},
		// go module zip: slashes flattened to hyphens, pseudo-version tail.
		{
			"github.com-stackrox-stackrox-v0.0.0-20260709101900-cfbbf6f1341e.zip",
			"github.com/stackrox/stackrox", "v0.0.0-20260709101900-cfbbf6f1341e",
		},
		// Unscoped name, prerelease suffix stays whole.
		{"mypkg-1.0.0-beta.2.tgz", "mypkg", "1.0.0-beta.2"},
		// Scoped npm in forager layout, digit-free name (sanity).
		{"@wagni_bot-web3-agent-1.2.0.tgz", "@wagni_bot/web3-agent", "1.2.0"},
		// CRAN-style underscore separator.
		{"devtools_2.5.2.tar.gz", "devtools", "2.5.2"},
		// Name doesn't prefix the filename: defer to ParseFilename.
		{"lodash-4.17.21.tgz", "react", ""},
		// Remainder isn't version-shaped: defer.
		{"foo-bar.tgz", "foo", ""},
		// deb/rpm carry release+arch after the version; must defer to
		// ParseFilename's anchored patterns rather than swallow the arch.
		{"wget_1.21.4-1ubuntu3_amd64.deb", "wget", ""},
		{"curl-8.0.0-1.fc40.x86_64.rpm", "curl", ""},
		// apk's version+release is the desired combined form.
		{"zfs-2.4.1-r0.apk", "zfs", "2.4.1-r0"},
		// Empty inputs.
		{"", "foo", ""},
		{"lodash-4.17.21.tgz", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.filename+"|"+tt.name, func(t *testing.T) {
			if got := VersionForName(tt.filename, tt.name); got != tt.want {
				t.Errorf("VersionForName(%q, %q) = %q, want %q", tt.filename, tt.name, got, tt.want)
			}
		})
	}
}

// TestWheelFilenameVersion covers PEP 427's compatibility tags. Before the
// dedicated wheel rule the generic tarball pattern swallowed the python, ABI and
// platform tags into the version, so 84k stored PyPI versions read like
// "0.5.0-cp312-cp312-macosx_26_0_arm64" and could never match an advisory's
// affected list.
func TestWheelFilenameVersion(t *testing.T) {
	for _, tc := range []struct{ file, name, version string }{
		{"pathview-0.14.2-py3-none-any.whl", "pathview", "0.14.2"},
		{"ranbval_sdk-0.5.0-cp312-cp312-macosx_26_0_arm64.whl", "ranbval_sdk", "0.5.0"},
		{"psevencore-2026.5.20-py2.py3-none-manylinux2014_x86_64.whl", "psevencore", "2026.5.20"},
		// optional build tag between version and the python tag
		{"foo-1.0-1-py3-none-any.whl", "foo", "1.0"},
		// local version identifier survives; it may not contain a hyphen
		{"torch-2.1.0+cu118-cp310-cp310-linux_x86_64.whl", "torch", "2.1.0+cu118"},
		// sdists are unaffected by the new rule
		{"requests-2.31.0.tar.gz", "requests", "2.31.0"},
	} {
		name, version, _ := ParseFilename(tc.file)
		if name != tc.name || version != tc.version {
			t.Errorf("ParseFilename(%q) = (%q, %q), want (%q, %q)",
				tc.file, name, version, tc.name, tc.version)
		}
	}
}

// TestWheelIdentity pins the sckit-worm case (2026-09-23): an uploaded
// memoryos-2.0.34-py3-none-any.whl was stored with version
// "2.0.34-py3-none-any" and no purl_base, so the pinned-sighting triage join on
// purl_base+version could never match the advisory naming 2.0.34. The wheel
// name alone is the whole identity: the registry from the format, the project
// from the distribution field under PEP 503, the release from the version field.
func TestWheelIdentity(t *testing.T) {
	for _, tc := range []struct {
		file, purl, version string
		ok                  bool
	}{
		{"memoryos-2.0.34-py3-none-any.whl", "pkg:pypi/memoryos", "2.0.34", true},
		// Build tag between version and python tag is not part of the release.
		{"memoryos-2.0.34-1-py3-none-any.whl", "pkg:pypi/memoryos", "2.0.34", true},
		{"My_Pkg.Name-1.0rc1-12b-cp312-cp312-manylinux_2_17_x86_64.whl", "pkg:pypi/my-pkg-name", "1.0rc1", true},
		{"torch-2.1.0+cu118-cp310-cp310-linux_x86_64.whl", "pkg:pypi/torch", "2.1.0+cu118", true},
		// A disclosure-date prefix is stripped the way ParseFilename strips it.
		{"2026-09-23-memoryos-2.0.34-py3-none-any.whl", "pkg:pypi/memoryos", "2.0.34", true},
		// Not wheels: an sdist names no registry, and a malformed wheel (too
		// few tags) is not guessed at.
		{"memoryos-2.0.34.tar.gz", "", "", false},
		{"memoryos-2.0.34-py3-any.whl", "", "", false},
		{"memoryos.whl", "", "", false},
	} {
		purl, version, ok := WheelIdentity(tc.file)
		if purl != tc.purl || version != tc.version || ok != tc.ok {
			t.Errorf("WheelIdentity(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.file, purl, version, ok, tc.purl, tc.version, tc.ok)
		}
	}
}

// TestVersionForNameWheel is the entry-path half of the same defect. Both
// uploadSample and fillSampleProvenance ask VersionForName first, with the
// package name already in hand, and only fall back to ParseFilename's wheel rule
// when it returns "". versionShape admits hyphens, so the name-anchored split
// returned the compatibility tags as version for every wheel it was asked about.
func TestVersionForNameWheel(t *testing.T) {
	for _, tc := range []struct{ file, name, want string }{
		{"memoryos-2.0.34-py3-none-any.whl", "memoryos", "2.0.34"},
		{"memoryos-2.0.34-7-py3-none-any.whl", "memoryos", "2.0.34"},
		// PEP 503: the escaped on-disk spelling matches the registry spelling.
		{"hermes_px-0.0.4-py3-none-any.whl", "hermes-px", "0.0.4"},
		{"Hermes_Px-0.0.4-py3-none-any.whl", "hermes.px", "0.0.4"},
		// Someone else's wheel: defer to ParseFilename rather than guess.
		{"memoryos-2.0.34-py3-none-any.whl", "requests", ""},
		// A malformed wheel is not split on the generic rule either.
		{"memoryos-2.0.34-py3-any.whl", "memoryos", ""},
	} {
		if got := VersionForName(tc.file, tc.name); got != tc.want {
			t.Errorf("VersionForName(%q, %q) = %q, want %q", tc.file, tc.name, got, tc.want)
		}
	}
}

// TestNPMScopeIdentity pins the canonical npm scope spelling the purl_base
// joins depend on: the "@" is percent-encoded in the namespace, matching
// parallax's pkg:npm/%40scope/name form, so a sighting for the sckit-worm
// package (the memtensor scope's memos-cloud-openclaw-plugin) and the stored
// sample share one key.
func TestNPMScopeIdentity(t *testing.T) {
	got, ok := SourcePURLIdentity("npm", "", "@memtensor/memos-cloud-openclaw-plugin")
	if want := "pkg:npm/%40memtensor/memos-cloud-openclaw-plugin"; !ok || got != want {
		t.Errorf("SourcePURLIdentity(npm scoped) = (%q, %v), want %q", got, ok, want)
	}
	if got := VersionlessPURL(CanonicalizePURL("pkg:npm/@memtensor/memos-cloud-openclaw-plugin@0.1.21")); got != "pkg:npm/%40memtensor/memos-cloud-openclaw-plugin" {
		t.Errorf("canonical scoped npm purl_base = %q", got)
	}
}

func TestRepairVersion(t *testing.T) {
	for _, tc := range []struct {
		file, name, stored, want string
		ok                       bool
	}{
		// Name tails the joint split absorbed, as stored in production.
		{"@girs-abi-3.0-4.7.0.tgz", "@girs/abi-3.0", "3.0-4.7.0", "4.7.0", true},
		{"@portrayal-arista-7010tx-48-0.1.1.tgz", "@portrayal/arista-7010tx-48", "7010tx-48-0.1.1", "0.1.1", true},
		{"@1doc-1ds-vue-mcp-1.1.6.tgz", "@1doc/1ds-vue-mcp", "1ds-vue-mcp-1.1.6", "1.1.6", true},
		{"@girs-webkit2webextension-4.1-4.9.0.tgz", "@girs/webkit2webextension-4.1", "4.1-4.9.0", "4.9.0", true},
		{
			"@central-icons-react-round-filled-radius-3-stroke-2-1.2.22.tgz",
			"@central-icons-react/round-filled-radius-3-stroke-2", "3-stroke-2-1.2.22", "1.2.22", true,
		},
		// Already right: nothing to do.
		{"@girs-abi-3.0-4.7.0.tgz", "@girs/abi-3.0", "4.7.0", "", false},
		// A different version that is not the name's tail glued on is left alone.
		{"@girs-abi-3.0-4.7.0.tgz", "@girs/abi-3.0", "9.9-4.7.0", "", false},
		{"mypkg-1.0.0-beta.2.tgz", "mypkg", "1.0.0", "", false},
		// The anchored split cannot answer: leave it.
		{"curl-8.0.0-1.fc40.x86_64.rpm", "curl", "8.0.0-1.fc40", "", false},
		{"x-1.0.0.tgz", "", "0-1.0.0", "", false},
	} {
		got, ok := RepairVersion(tc.file, tc.name, tc.stored)
		if got != tc.want || ok != tc.ok {
			t.Errorf("RepairVersion(%q, %q, %q) = %q, %v; want %q, %v", tc.file, tc.name, tc.stored, got, ok, tc.want, tc.ok)
		}
	}
}

// Every file in OpenBSD's package index (2026-12-19) whose version the joint
// guess misreads, with some it reads right.
func TestOpenBSDVersion(t *testing.T) {
	for _, tc := range []struct{ file, name, want string }{
		{"aspell-it-2.2_20050523.0p0v1.tgz", "aspell-it", "2.2_20050523.0p0v1"},
		{"aspell-pl-6.0_20061121.0p0v1.tgz", "aspell-pl", "6.0_20061121.0p0v1"},
		{"hyperscan-5.4.2.1p0-sse4_2.tgz", "hyperscan", "5.4.2.1p0-sse4_2"},
		{"hyperscan.dbg-5.4.2.1p0-sse4_2.tgz", "hyperscan.dbg", "5.4.2.1p0-sse4_2"},
		{"ltcltk-0.9_5.tgz", "ltcltk", "0.9_5"},
		{"mcl-14_137p0.tgz", "mcl", "14_137p0"},
		{"ntfs_3g-2026.11.23.tgz", "ntfs_3g", "2026.11.23"},
		{"range-v3-0.12.0p0.tgz", "range-v3", "0.12.0p0"},
		{"rtl_433-25.12.tgz", "rtl_433", "25.12"},
		{"x86_64-elf-binutils-2.40p0.tgz", "x86_64-elf-binutils", "2.40p0"},
		{"x86_64-elf-gcc-12.2.0.tgz", "x86_64-elf-gcc", "12.2.0"},
		{"zoem-11_166.tgz", "zoem", "11_166"},
		{"curl-8.24.0.tgz", "curl", "8.24.0"},
		{"ttyp0-2.1p1-nbs.tgz", "ttyp0", "2.1p1-nbs"},
	} {
		// Both spellings of the package say the same of its file.
		for _, purl := range []string{"pkg:openbsd/" + tc.name, "pkg:openbsd/" + tc.name + "-" + tc.want} {
			if got := OpenBSDVersion(tc.file, purl); got != tc.want {
				t.Errorf("OpenBSDVersion(%q, %q) = %q, want %q", tc.file, purl, got, tc.want)
			}
		}
	}
	for _, tc := range []struct{ file, purl string }{
		{"curl-8.24.0.tgz", "pkg:openbsd/wget"},
		{"curl-8.24.0.tgz", "pkg:netbsd/curl"},
		{"curl-8.24.0.tgz", ""},
		{"5c3d224fc56f", "pkg:openbsd/curl"},
	} {
		if got := OpenBSDVersion(tc.file, tc.purl); got != "" {
			t.Errorf("OpenBSDVersion(%q, %q) = %q, want none", tc.file, tc.purl, got)
		}
	}
	// A port's source is named for the port; its version is the distfile's own.
	if got := OpenBSDVersion("libsigc++-3.6.0.tar.xz", "pkg:openbsd/libsigc%2B%2B-2"); got != "3.6.0" {
		t.Errorf("libsigc++ source = %q, want 3.6.0", got)
	}
}

// File names as the stores' own indexes list them (2026-12-19), each with a
// version some earlier pattern misread.
func TestIndexFilenames(t *testing.T) {
	for _, tc := range []struct{ file, name, version string }{
		{"acl-2.4.0-1-x86_64.pkg.tar.zst", "acl", "2.4.0-1"},
		{"grub-2:2.16-1-x86_64.pkg.tar.zst", "grub", "2:2.16-1"},
		{"iptables-legacy-1:1.8.13-1-x86_64.pkg.tar.zst", "iptables-legacy", "1:1.8.13-1"},
		{"ca-certificates-20241010-r0.apk", "ca-certificates", "20241010-r0"},
		{"x264-0_git20191217-r2.apk", "x264", "0_git20191217-r2"},
		{"build-base-1-r8.apk", "build-base", "1-r8"},
		{"_current_repodata_hack_gcc_linux_64_75-0.0.1-0.conda", "_current_repodata_hack_gcc_linux_64_75", "0.0.1"},
		{"numpy-2.2.0-py312h1234567_0.conda", "numpy", "2.2.0"},
		{"abseil-py-2.1.0-pyhd8ed1ab_0.tar.bz2", "abseil-py", "2.1.0"},
		{"tvheadend-4.3^20261203git80f4b3a-1.fc46.x86_64.rpm", "tvheadend", "4.3^20261203git80f4b3a-1.fc46"},
		{"awesome-shifty-git20140405-1.25.noarch.rpm", "awesome-shifty", "git20140405-1.25"},
		{"as10k1-A0.99-29.6.x86_64.rpm", "as10k1", "A0.99-29.6"},
		// Homebrew's sources, many named for a tag alone.
		{"v0.12.0.tar.gz", "", "v0.12.0"},
		{"1.4.tar.gz", "", "1.4"},
		{"v3.1.17.0.tar.gz", "", "v3.1.17.0"},
		{"20260817.0.tar.gz", "", "20260817.0"},
		{"v2.0.0-rc.1.tar.gz", "", "v2.0.0-rc.1"},
		{"sendmail.8.9.1.tar.gz", "sendmail", "8.9.1"},
		{"ack-v3.10.0", "", ""},
		{"1.53.0-1.tar.gz", "", "1.53.0-1"},
		{"make-4.4.1.tar.lz", "make", "4.4.1"},
		{"zsh-fast-syntax-highlighting-1.56_1~2$tnqy9zmo.pkg", "zsh-fast-syntax-highlighting", "1.56_1"},
		{"mangowm-mango-0.19.18_GH0.tar.gz", "mangowm-mango", "0.19.18"},
		{"herumi-xbyak-v7.48_GH0.tar.gz", "herumi-xbyak", "7.48"},
	} {
		name, version, _ := ParseFilename(tc.file)
		if name != tc.name || version != tc.version {
			t.Errorf("ParseFilename(%q) = %q, %q; want %q, %q", tc.file, name, version, tc.name, tc.version)
		}
		// Knowing the name must not make it worse.
		if got := VersionForName(tc.file, tc.name); got != "" && got != tc.version {
			t.Errorf("VersionForName(%q, %q) = %q, want %q or none", tc.file, tc.name, got, tc.version)
		}
	}
}
