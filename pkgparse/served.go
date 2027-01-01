package pkgparse

import (
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
)

// foragerFixed is when forager stopped fetching a package's current release in
// place of a missing one (it did from 2026-06-04 to 2026-08-26).
var foragerFixed = time.Date(2026, 8, 27, 0, 0, 0, 0, time.UTC)

// semver is a whole semantic version, as npm and Open VSX require of every
// release. A misread version ("3.0-4.7.0") is not one.
var semver = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[0-9a-z.-]+)?$`)

// pep440 splits a PyPI version as PEP 440 reads it, in any spelling it allows:
// epoch, release, pre-release, post-release and development release, with any
// local part ("+cpu") left out of the groups.
var pep440 = regexp.MustCompile(`^(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?` +
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?` +
	`(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+[0-9a-z]+(?:[-_.][0-9a-z]+)*)?$`)

// ServedVersion returns the version that a file downloaded from rawURL at
// fetched (nil if unknown) as release claimed of package purl should be filed under. That is claimed,
// unless the URL is where purl's registry, or a mirror of it, keeps another
// release: then it is that one. Forager once fetched a package's current
// release when the one a feed named was gone, and claimed the one named
// (see foragerFixed).
//
// npm and Open VSX build the URL from the release, so there it is proof. PyPI
// keeps the file name its uploader chose, which may state another version than
// the release does (camfr 20080819 holds camfr-0.0.0-…whl), so there it counts
// only for a file fetched while forager had the fault, or at no known time.
//
// A claim on npm's 0.0.0-stage stands: a package has many files of that
// version, and some are filed as 0.0.0-stage.<digest> to tell them apart.
//
// It knows npm, PyPI and Open VSX, whose URLs state the package and version.
// A URL for some other package, a version either side cannot read, or two
// spellings of one version leave claimed as it is.
func ServedVersion(rawURL, purl, claimed string, fetched *time.Time) string {
	u, err := url.Parse(rawURL)
	if err != nil || claimed == "" {
		return claimed
	}
	base, _, _ := strings.Cut(VersionlessPURL(purl), "?")
	kind, name, _ := strings.Cut(strings.TrimPrefix(base, "pkg:"), "/")
	if name, err = url.PathUnescape(name); err != nil || name == "" {
		return claimed
	}

	var served string
	canonical := canonicalSemver
	switch kind {
	case "npm":
		// /@scope/name/-/name-1.2.3.tgz
		dir, file, ok := strings.Cut(u.Path, "/-/")
		if !ok || !strings.HasSuffix(strings.ToLower(dir), "/"+strings.ToLower(name)) {
			return claimed
		}
		file, ok = strings.CutSuffix(file, ".tgz")
		if prefix := path.Base(name) + "-"; ok && len(file) > len(prefix) && strings.EqualFold(file[:len(prefix)], prefix) {
			served = file[len(prefix):]
		}
	case "pypi":
		// /packages/<hash>/name-1.2.3-py3-none-any.whl, or name-1.2.3.tar.gz
		if fetched != nil && !fetched.Before(foragerFixed) {
			return claimed
		}
		canonical = canonicalPEP440
		file := path.Base(u.Path)
		if strings.HasSuffix(file, ".whl") {
			served = VersionForName(file, name)
		} else if stem, ok := strings.CutSuffix(file, ".tar.gz"); ok && len(stem) > len(name) &&
			pep503(stem[:len(name)]) == pep503(name) && stem[len(name)] == '-' {
			served = stem[len(name)+1:]
		}
	case "vscode-extension", "openvsx":
		// /api/publisher/name/1.2.3/file/…, or with a platform before the version
		rest, ok := strings.CutPrefix(strings.ToLower(u.Path), "/api/"+strings.ToLower(name)+"/")
		if dir, _, found := strings.Cut(rest, "/file/"); ok && found && strings.EqualFold(u.Hostname(), "open-vsx.org") {
			served = path.Base(dir)
		}
	default:
	}
	got, want := canonical(served), canonical(claimed)
	if served == "0.0.0-stage" || got == "" || want == "" || got == want {
		return claimed
	}
	return served
}

// canonicalSemver spells a semantic version one way, or returns "" when v is
// not one. Build metadata is dropped: npm's file names leave it out.
func canonicalSemver(v string) string {
	v, _, _ = strings.Cut(strings.TrimPrefix(strings.ToLower(v), "v"), "+")
	if !semver.MatchString(v) {
		return ""
	}
	return v
}

// canonicalPEP440 spells a PyPI version one way, or returns "" when v is not
// one: 1.0, 1.0.0 and v1 are the same release, as are 1.0-beta.2 and 1.0b2. The
// local part is dropped, since a claim on a release often leaves it out.
func canonicalPEP440(v string) string {
	m := pep440.FindStringSubmatch(strings.TrimPrefix(strings.ToLower(v), "v"))
	if m == nil {
		return ""
	}
	number := func(s string) string {
		if s = strings.TrimLeft(s, "0"); s == "" {
			return "0"
		}
		return s
	}
	parts := strings.Split(m[2], ".")
	for i := range parts {
		parts[i] = number(parts[i])
	}
	for len(parts) > 1 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	out := number(m[1]) + "!" + strings.Join(parts, ".")
	switch m[3] {
	case "":
	case "a", "alpha":
		out += "a" + number(m[4])
	case "b", "beta":
		out += "b" + number(m[4])
	default:
		out += "rc" + number(m[4])
	}
	if m[5] != "" || m[6] != "" {
		out += ".post" + number(m[5]+m[7])
	}
	if m[8] != "" {
		out += ".dev" + number(m[9])
	}
	return out
}
