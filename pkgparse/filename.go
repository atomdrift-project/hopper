// Package pkgparse extracts package name and version from a download
// filename. Used by hopper's walker (when scanning files) and forager's
// relayout (when migrating legacy paths to the new layout). Lives here
// because forager depends on hopper but not vice versa, so a shared
// helper that both consume must live in hopper.
//
// The parser is regex-based and conservative: when no recognized format
// matches, it returns ("", "") rather than guessing. This means the
// downstream "_unknown" path placeholder fires for files we don't
// confidently recognize — preferable to a wrong parse that splits a
// filename at the wrong boundary.
package pkgparse

import (
	"regexp"
	"strings"
)

// filenamePatterns matches the (name, version) split for the package
// formats forager downloads. Patterns are tried in order; the first
// match wins. Each must use named groups "name" and "version" so
// ParseFilename can extract them generically.
//
// Versions must start with a digit (or "v" prefix on opt-in patterns)
// so trailing non-version segments can never be misclassified as the
// version. Hyphenated package names like "ztunnel-1.29-compat" are
// handled by the greedy `(.+)` name capture combined with anchored
// trailing constraints (e.g. -r\d+\.apk for apk).
var filenamePatterns = []*regexp.Regexp{
	// A source archive named for its tag alone, as GitHub serves one:
	// "v0.12.0.tar.gz". It holds no name, and the first number is not one.
	tagPattern,

	// Greedy-name patterns first: distro packages whose version+release
	// has its own anchor (e.g. -rN, .arch.rpm) so we can rely on greedy
	// `(.+)` for the name and let the trailing constraints lock in the
	// boundary at the LAST hyphen-digit before the version-anchor.

	// alpine/wolfi apk: <name>-<version>-r<rel>.apk. The arch is not in the
	// filename (it lives in the repository path), so no arch group.
	// Only the release follows a hyphen, so a version needs no dot to be told
	// from the name ("ca-certificates-20241010-r0").
	regexp.MustCompile(`^(?P<name>.+)-(?P<version>\d[^-]*-r\d+)\.apk$`),

	// debian deb: <name>_<version>_<arch>.deb.
	regexp.MustCompile(`^(?P<name>[^_]+)_(?P<version>[^_]+)_(?P<arch>[^_]+)\.deb$`),

	// rpm: <name>-<version>-<release>.<arch>.rpm. Combine version+release.
	// Neither may hold a hyphen; a version may start with a letter and hold a
	// "^" ("git20140405-1.25", "4.3^20261203git80f4b3a-1.fc46").
	regexp.MustCompile(`^(?P<name>.+)-(?P<version>[^-]+-[^-]+)\.(?P<arch>\w+)\.rpm$`),

	// archlinux .pkg.tar.zst: <name>-<version>-<release>-<arch>.pkg.tar.zst. No
	// field after the name may hold a hyphen; the version may have an epoch
	// ("2:2.16-1") and start with a letter ("r123.abc-1").
	regexp.MustCompile(`^(?P<name>.+)-(?P<version>[^-]+-[\d.]+)-(?P<arch>\w+)\.pkg\.tar\.\w+$`),

	// freebsd: <name>-<version>~<n>$<hash>.pkg. The version holds no hyphen.
	regexp.MustCompile(`^(?P<name>.+)-(?P<version>[^-]+)~\d+\$\w+\.pkg$`),

	condaPattern,

	// docker / OCI image tarballs with underscore separators.
	// Multiple underscore segments (registry_namespace_image_version);
	// greedy name gives "registry_namespace_image", version is the digit-
	// led tail.
	regexp.MustCompile(`^(?P<name>.+)_(?P<version>\d[\w.+~-]*?)\.(?:tgz|tar\.gz|tar\.bz2|tar\.xz|tar\.lz|tar\.zst|tar)$`),

	// CRAN / GNU autotools tarballs with single underscore separator.
	// Anchored to no-underscore name so it doesn't grab docker images.
	regexp.MustCompile(`^(?P<name>[^_]+)_(?P<version>\d[\w.+~-]*?)\.(?:tgz|tar\.gz|tar\.bz2|tar\.xz|tar\.lz|tar\.zst|tar)$`),

	// golang module zip with major-version suffix in the name and the
	// actual version after: github.com-X-Y-vN-vN.N.N.zip. Without this
	// rule the non-greedy generic regex would split before the first
	// vN, leaving "vN-" attached to the version.
	regexp.MustCompile(`^(?P<name>.+-v\d+)-(?P<version>v\d[\w.+~-]*)\.zip$`),

	// PEP 427 wheel: {distribution}-{version}(-{build})?-{python}-{abi}-
	// {platform}.whl. Every field is hyphen-delimited, and neither the
	// distribution nor the version may contain a hyphen (the spec escapes it to
	// "_"), so the compatibility tags separate cleanly from the version.
	//
	// Before the generic rule, which treats a wheel like a tarball and captures
	// all three tags as part of the version: "0.5.0-cp312-cp312-macosx_26_0_arm64"
	// instead of "0.5.0". That reading is not cosmetic -- it is the version a
	// PyPI advisory's affected list is matched against, so a wheel could never
	// match a claim naming the release it actually is.
	wheelPattern,

	// Non-greedy-name patterns: tarball / wheel / crate / jar / gem /
	// nupkg / vsix / crx / xpi / AppImage. Non-greedy `(.+?)` captures
	// the shortest plausible name so the version captures all trailing
	// build metadata (semver build suffixes like "1.0.6+spec-1.1.0").
	// Version may carry an optional "v" prefix. The tarball alternation
	// includes the pre-gzip era's spellings (.tar.Z compress, .taz,
	// .tbz2, .txz) so thirty-year-old source releases parse too.
	regexp.MustCompile(`^(?P<name>.+?)-(?P<version>v?\d[\w.+~-]*)\.` +
		`(?:tgz|taz|tbz2|txz|tar\.gz|tar\.bz2|tar\.xz|tar\.lz|tar\.zst|tar\.[zZ]|tar|whl|crate|jar|gem|nupkg|zip|vsix|crx|xpi|AppImage)$`),

	// Dotted-separator source tarballs of the same era: sendmail.8.9.1.tar.gz.
	// After the hyphen rule, so a dotted *name* with a hyphen split
	// ("mod.ssl-2.8.tar.gz") keeps its hyphen boundary; archive
	// extensions only — dotted names with versions are otherwise too
	// ambiguous to guess.
	regexp.MustCompile(`^(?P<name>.+?)\.(?P<version>\d[\w+~-]*(?:\.[\w+~-]+)*?)\.` +
		`(?:tgz|taz|tbz2|txz|tar\.gz|tar\.bz2|tar\.xz|tar\.lz|tar\.zst|tar\.[zZ]|tar|zip)$`),

	// nuget with dot-separated name + version (Microsoft.X.Y.Z.W.nupkg).
	// Non-greedy name so version grabs the trailing dotted-int sequence.
	regexp.MustCompile(`^(?P<name>.+?)\.(?P<version>\d[\w.+~-]*)\.nupkg$`),

	// portableapps installer: <Name>Portable_<version>.paf.exe.
	regexp.MustCompile(`^(?P<name>.+?)_(?P<version>\d[\w.+~-]*)\.paf\.exe$`),

	// generic last-ditch: any name-version.ext shape (dotted ext OK). An
	// extension starts with a letter, or is 7z: the "0" of "ack-v3.10.0" is
	// the version's.
	regexp.MustCompile(`^(?P<name>.+?)-(?P<version>v?\d[\w.+~]*)\.(?:[A-Za-z][\w.]*|7z)$`),
}

// ParseFilename extracts package name, version, and — for the distro formats
// whose filenames carry one (deb/rpm/alpm) — the package architecture from a
// download filename. arch is the purl-spec `arch` qualifier value, "" when the
// format doesn't encode one (apk keeps it in the repository path). Returns
// ("", "", "") when no recognized format matches.
//
// Examples:
//
//	"lodash-4.17.21.tgz"             → ("lodash", "4.17.21", "")
//	"zfs-2.4.1-r0.apk"               → ("zfs", "2.4.1-r0", "")
//	"ztunnel-1.29-compat-1.29.0-r0.apk" → ("ztunnel-1.29-compat", "1.29.0-r0", "")
//	"curl-8.0.0-1.fc40.x86_64.rpm"   → ("curl", "8.0.0-1.fc40", "x86_64")
//	"wget_1.21.4-1ubuntu3_amd64.deb" → ("wget", "1.21.4-1ubuntu3", "amd64")
//	"python-3.12.0-1-x86_64.pkg.tar.zst" → ("python", "3.12.0-1", "x86_64")
//	"NotepadPPPortable_8.9.4.paf.exe" → ("NotepadPPPortable", "8.9.4", "")
//	"github.com-gorilla-mux-v1.8.1.zip" → ("github.com-gorilla-mux", "v1.8.1", "")
//	"2026-03-18-big-nunber-v5.0.5.zip" → ("big-nunber", "v5.0.5", "")
//	"cjpalhdlnbpafiamejdnhcphjbkeiagm.crx" → ("", "", "")  (no version)
//	"evil.exe"                        → ("", "", "")
func ParseFilename(filename string) (name, version, arch string) {
	filename = portSuffix.ReplaceAllString(datePrefix.ReplaceAllString(filename, ""), "-$1$2")
	for _, re := range filenamePatterns {
		m := re.FindStringSubmatch(filename)
		if m == nil {
			continue
		}
		if re == tagPattern {
			return "", m[re.SubexpIndex("version")], ""
		}
		nameIdx := re.SubexpIndex("name")
		versionIdx := re.SubexpIndex("version")
		if nameIdx <= 0 || versionIdx <= 0 {
			continue
		}
		if archIdx := re.SubexpIndex("arch"); archIdx > 0 {
			arch = m[archIdx]
		}
		return m[nameIdx], m[versionIdx], arch
	}
	return "", "", ""
}

// tagPattern is a version and an archive's extension, with no name before them.
var tagPattern = regexp.MustCompile(`^(?P<version>v?\d+(?:[._]\d+)+(?:[-+~._A-Za-z][\w.+~-]*?)?)\.` +
	`(?:tgz|taz|tbz2|txz|tar\.gz|tar\.bz2|tar\.xz|tar\.lz|tar\.zst|tar\.[zZ]|tar|zip)$`)

// firefoxPattern is how addons.mozilla.org names an add-on's file. It writes
// the add-on's own hyphens as "_", so the first hyphen is the version's.
var firefoxPattern = regexp.MustCompile(`^[^-]+-(\d.*)\.xpi$`)

// condaPattern is <name>-<version>-<build>.conda, or .tar.bz2 for the older
// format, which is told from a source archive by its build: one of conda-build's
// own, such as "pyhd8ed1ab_0" or "py312h1234567_1". Only the name may hold a
// hyphen. The build is not part of the version, which the channel names alone.
var condaPattern = regexp.MustCompile(`^(?P<name>.+)-(?P<version>[^-]+)-(?:[^-]+\.conda|(?:\w*h[0-9a-f]{7}|py\w*)_\d+\.tar\.bz2)$`)

// wheelPattern is the PEP 427 wheel rule, shared by ParseFilename's pattern list
// and ParseWheel so the two can never disagree about where a wheel's version
// ends. The optional build tag must start with a digit per the spec, which is
// what lets it sit between the version and the python tag unambiguously.
var wheelPattern = regexp.MustCompile(`^(?P<name>[^-]+)-(?P<version>\d[^-]*)(?:-\d[^-]*)?-[^-]+-[^-]+-[^-]+\.whl$`)

// ParseWheel splits a PEP 427 wheel filename,
// {distribution}-{version}(-{build})?-{python}-{abi}-{platform}.whl, into its
// distribution name and version. ok is false for anything that is not a
// well-formed wheel name.
//
// A wheel is the one download format whose filename is a complete, unambiguous
// identity: the spec forbids a hyphen inside either the distribution or the
// version, so the split needs no guessing and no outside knowledge of the name.
// That is why callers holding a wheel should prefer this over the name-anchored
// [VersionForName], whose loose version shape happily swallows the three
// compatibility tags ("2.0.34-py3-none-any"), and why the format alone is
// enough to name the registry (see [WheelIdentity]).
func ParseWheel(filename string) (name, version string, ok bool) {
	m := wheelPattern.FindStringSubmatch(datePrefix.ReplaceAllString(filename, ""))
	if m == nil {
		return "", "", false
	}
	return m[wheelPattern.SubexpIndex("name")], m[wheelPattern.SubexpIndex("version")], true
}

// WheelIdentity returns the version-less purl_base a wheel filename implies —
// "pkg:pypi/<PEP 503 name>", the same canonical spelling [SourcePURLIdentity]
// and parallax produce for PyPI — and its version. ok is false when filename is
// not a wheel.
//
// A .whl is only ever a Python distribution, so the registry is known from the
// format even when nothing else about the file's origin is: an upload with no
// producer sidecar lands in the "_unknown" tree with no ecosystem, and without
// this its purl_base stayed empty, which hid it from every queue and sighting
// join keyed on purl_base+version. A source distribution (.tar.gz/.zip) gets no
// such inference: the same archive shape is every other ecosystem's tarball too,
// so the format does not name the registry.
func WheelIdentity(filename string) (purlBase, version string, ok bool) {
	name, version, ok := ParseWheel(filename)
	if !ok {
		return "", "", false
	}
	purlBase, ok = SourcePURLIdentity("pypi", "", name)
	if !ok {
		return "", "", false
	}
	return purlBase, version, true
}

// archiveExtensions are the suffixes VersionForName strips before splitting,
// compound forms first so ".tar.gz" wins over ".gz"-less ".tar".
var archiveExtensions = []string{
	".tar.gz", ".tar.bz2", ".tar.xz", ".tar.lz", ".tar.zst", ".tar.Z", ".tar.z", ".paf.exe",
	".tgz", ".taz", ".tbz2", ".txz", ".tar", ".whl", ".crate", ".jar", ".gem",
	".nupkg", ".zip", ".vsix", ".crx", ".xpi", ".AppImage", ".apk",
}

// versionShape is the loose validity check for a name-anchored version tail:
// digit-led (optional "v"), then the usual version alphabet.
var versionShape = regexp.MustCompile(`^v?\d[\w.+~-]*$`)

// datePrefix matches a leading YYYY-MM-DD- disclosure-date stamp, as used by
// threat-feed datasets that name samples "<date>-<name>-v<version>.zip"
// (Datadog's malicious-packages layout). Without stripping it, the generic
// name/version split takes the year as the name: "2026-03-18-big-nunber-v5.0.5.zip"
// parsed as name "2026". The month/day digit bounds keep version-like names
// ("1234-56-78-foo") from being mistaken for dates.
var datePrefix = regexp.MustCompile(`^(?:19|20)\d\d-[01]\d-[0-3]\d-`)

// portSuffix matches what FreeBSD's ports add to a source archive they take
// from GitHub or GitLab, and the tag's "v" ahead of the port's version:
// "herumi-xbyak-v7.48_GH0.tar.gz" is 7.48.
var portSuffix = regexp.MustCompile(`-v?(\d[^-]*)_G[HL]\d+(\.[A-Za-z][\w.]*)$`)

// VersionForName extracts the version from a download filename when the
// package name is already known (e.g. from a forager path component or feed
// metadata), anchoring the split at the name instead of re-deriving both
// halves jointly. ParseFilename must guess the name/version boundary, and for
// digit-bearing names it guesses wrong: "@kl-starfish-test-01-1.0.0.tgz"
// splits at the first hyphen-digit, yielding version "01-1.0.0". With the
// name in hand there is no ambiguity: flatten it the way the download layouts
// do, strip it, and what remains (minus the archive extension) is the version.
//
// Flattenings tried, in order:
//
//	@scope/pkg	→ @scope-pkg   (npm scoped tarballs in forager layout)
//	@scope/pkg	→ scope__pkg   (jsr.io tarballs)
//	a/b/c      → a-b-c        (go module zips)
//	@scope/pkg	→ pkg          (npm registry-native tarball name)
//	name as-is
//
// Returns "" when the name doesn't prefix the filename or the remainder
// doesn't look like a version; callers should then fall back to
// ParseFilename's joint guess.
func VersionForName(filename, name string) string {
	if name == "" || filename == "" {
		return ""
	}
	// A wheel's version ends at the first hyphen by spec, and the generic
	// split below would hand back the compatibility tags as part of it
	// ("2.0.34-py3-none-any" for memoryos-2.0.34-py3-none-any.whl), because
	// versionShape admits hyphens for the formats that need them. Anchor on
	// the wheel rule instead, comparing names under PEP 503 so the "_"-escaped
	// spelling on disk matches a registry spelling with "-" or ".". A name
	// that does not match is not this package's wheel: say so, and let the
	// caller fall back to ParseFilename, which applies the same wheel rule.
	if strings.HasSuffix(filename, ".whl") {
		wheelName, version, ok := ParseWheel(filename)
		if ok && pep503(wheelName) == pep503(name) {
			return version
		}
		return ""
	}
	// Only formats whose filenames are exactly <name><sep><version>.<ext>.
	// deb/rpm/alpm carry release+arch after the version, and conda a build; their
	// anchored ParseFilename patterns split them correctly, so defer to that.
	if strings.Contains(filename, ".pkg.tar.") || condaPattern.MatchString(filename) {
		return ""
	}
	filename = portSuffix.ReplaceAllString(filename, "-$1$2")
	base := ""
	for _, ext := range archiveExtensions {
		if before, ok := strings.CutSuffix(filename, ext); ok {
			base = before
			break
		}
	}
	if base == "" {
		return ""
	}

	flat := strings.ReplaceAll(name, "/", "-")
	candidates := []string{
		flat,
		strings.ReplaceAll(strings.TrimPrefix(name, "@"), "/", "__"),
		strings.TrimPrefix(flat, "@"),
	}
	if i := strings.LastIndex(name, "/"); i >= 0 {
		candidates = append(candidates, name[i+1:])
	}
	candidates = append(candidates, name)

	for _, c := range candidates {
		for _, sep := range []string{"-", "_"} {
			rest, ok := strings.CutPrefix(base, c+sep)
			if !ok {
				continue
			}
			if versionShape.MatchString(rest) {
				return rest
			}
		}
	}
	return ""
}

// RepairVersion corrects a version the joint [ParseFilename] guess stored for
// a digit-bearing name: the release with the name's tail glued to its front,
// such as "3.0-4.7.0" for release 4.7.0 of @girs/abi-3.0. It returns the
// name-anchored version ([VersionForName]) and true only when stored is
// exactly that version behind a tail the name ends with, so a version that is
// merely different, such as a producer's claim or a rebuild, is never touched.
func RepairVersion(filename, name, stored string) (string, bool) {
	want := VersionForName(filename, name)
	if want == "" || want == stored {
		return "", false
	}
	for _, sep := range []string{"-", "_"} {
		tail, ok := strings.CutSuffix(stored, sep+want)
		if !ok || tail == "" {
			continue
		}
		for _, joint := range []string{"-", "_", "/"} {
			if strings.HasSuffix(name, joint+tail) {
				return want, true
			}
		}
	}
	return "", false
}

// CorrectVersion returns the version that a file stored as stored should have,
// which is stored itself unless it is a known misreading: a PURL's encoding left
// in ("v2.12.0%2Bincompatible"), what a FreeBSD port's, an Arch package's or a
// conda package's file name holds besides ("0.19.18_GH0", "2.4.0-1-x86_64.pkg",
// "2.2.0-py312h1234567_0"), a tag's first number taken for a name ("12.0" of
// v0.12.0.tar.gz), a Firefox add-on's newer file, an OpenBSD package's
// misread one ([OpenBSDVersion]), or a name's tail ([RepairVersion]). name and
// purl are what the file's sidecar, or else its path and row, say it is.
func CorrectVersion(filename, name, purl, stored string) string {
	if v := OpenBSDVersion(filename, purl); v != "" {
		return v
	}
	v := stored
	if strings.HasPrefix(purl, "pkg:") {
		v = DecodeVersion(v)
	}
	if m := tagPattern.FindStringSubmatch(filename); len(m) > 1 && strings.HasSuffix(m[1], "."+v) {
		return m[1] // the first number was read as the name
	}
	switch {
	case strings.HasPrefix(purl, "pkg:firefox/"):
		// The store serves its current file, which may be newer than the poll
		// or the claim that asked for it.
		if m := firefoxPattern.FindStringSubmatch(filename); m != nil {
			v = m[1]
		}
	case strings.HasPrefix(purl, "pkg:freebsd/") && portVersion.MatchString(v):
		v = portVersion.ReplaceAllString(v, "$1")
	case strings.HasPrefix(purl, "pkg:alpm/"), strings.HasPrefix(purl, "pkg:conda/"):
		if _, read, _ := ParseFilename(filename); read != "" && strings.HasPrefix(v, read+"-") {
			v = read
		}
	default:
	}
	if repaired, ok := RepairVersion(filename, name, v); ok {
		return repaired
	}
	return v
}

// portVersion is a version with portSuffix's additions.
var portVersion = regexp.MustCompile(`^v?(\d.*)_G[HL]\d+$`)

// CorrectName returns the package URL that a package stored under stored should
// have, given the name its sidecar claims, which is stored itself unless a part
// of that name was dropped: until 2026-12-19 a Clojars library's group and a BSD
// port's category were, so pkg:clojars/ring-core was everyone's.
func CorrectName(name, stored string) string {
	typ, rest, ok := strings.Cut(strings.TrimPrefix(stored, "pkg:"), "/")
	switch typ {
	case "clojars", "freebsd", "netbsd", "openbsd":
	default:
		return stored
	}
	if !ok || !strings.Contains(name, "/") {
		return stored
	}
	full, ok := SourcePURLIdentity(typ, "", name)
	if !ok || !strings.HasSuffix(full, "/"+lastSegment(rest)) {
		return stored
	}
	return full
}

// OpenBSDVersion returns the version of the OpenBSD package purl names, as the
// name of its file gives it: "2.2_20050523.0p0v1" for pkg:openbsd/aspell-it and
// aspell-it-2.2_20050523.0p0v1.tgz, where [ParseFilename] takes the last "_" for
// the separator. purl may be the older spelling that holds the version too. It
// is "" for any other package, and for a file not named after this one.
func OpenBSDVersion(filename, purl string) string {
	rest, ok := strings.CutPrefix(VersionlessPURL(CanonicalizePURL(purl)), "pkg:openbsd/")
	if !ok {
		return ""
	}
	name, ok := unescapePURL(rest)
	if !ok {
		return ""
	}
	return VersionForName(filename, name)
}
