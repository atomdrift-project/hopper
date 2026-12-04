package pkgparse

import (
	"net/url"
	"strings"
)

// A source is the registry or feed a file came from, named by its registry
// key: the vocabulary buildTyped renders package URLs from and domainType
// maps download hosts onto ("npm", "openvsx", "vscode", "fedora", "aur"). One
// file can have several: its package URL names one, and every feed that
// delivered it names another.

// Source returns the source a package URL names: "npm" for pkg:npm/left-pad,
// "fedora" for pkg:rpm/fedora/curl, "openvsx" for a vscode-extension whose
// repository_url is Open VSX. A distro type's namespace is its distro, so it
// is the source even when no key here spells it ("redhat"); a repository_url
// on a host that names a source outranks the type. "" when purl is not a
// package URL.
func Source(purl string) string {
	purl = CanonicalizePURL(purl)
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	rest, _, _ = strings.Cut(rest, "#")
	body, quals, _ := strings.Cut(rest, "?")
	typ, path, _ := strings.Cut(body, "/")
	typ = asciiLower(typ)
	if host := qualifierHost(quals, "repository_url"); host != "" {
		if key, ok := hostSource(host); ok {
			return key
		}
	}
	switch typ {
	case "deb", "rpm", "apk", "alpm":
		if ns, _, found := strings.Cut(path, "/"); found {
			return sourceKey(ns)
		}
		return typ
	case "chrome-extension":
		return "chrome"
	case "vscode-extension":
		return "vscode"
	default:
		return sourceKey(typ)
	}
}

// FeedSource returns the source a delivering feed names: the key of a
// registry host ("open-vsx.org" is "openvsx", "aur.archlinux.org" is "aur"),
// else the feed itself, lowercased, for feeds that are no registry
// ("urlhaus", "triage"). "" for a feed no key could spell.
func FeedSource(feed string) string {
	feed = asciiLower(strings.TrimSpace(feed))
	if key, ok := hostSource(feed); ok {
		return key
	}
	return sourceKey(feed)
}

// hostSource maps a host to the source it serves: the hosts that name a
// different source than their registrable domain first, then domainType on
// the host and each parent domain in turn.
func hostSource(host string) (string, bool) {
	switch host {
	case "aur.archlinux.org":
		return "aur", true
	case "chromewebstore.google.com", "chrome.google.com":
		return "chrome", true
	case "marketplace.visualstudio.com":
		return "vscode", true
	case "pkg.go.dev", "proxy.golang.org":
		return "golang", true
	case "plugins.jetbrains.com":
		return "jetbrains", true
	case "pub.dev":
		return "pub", true
	case "gentoo.org":
		return "gentoo", true
	case "rpmfusion.org":
		return "rpmfusion", true
	}
	for d := host; d != ""; {
		if key, ok := domainType(d); ok {
			return key, true
		}
		_, parent, found := strings.Cut(d, ".")
		if !found || !strings.Contains(parent, ".") {
			break
		}
		d = parent
	}
	return "", false
}

// qualifierHost returns the host of a URL-valued qualifier, written with a
// scheme or without one. "" when the qualifier is absent or no URL.
func qualifierHost(quals, key string) string {
	for q := range strings.SplitSeq(quals, "&") {
		k, v, _ := strings.Cut(q, "=")
		if !strings.EqualFold(k, key) {
			continue
		}
		v, ok := unescapePURL(v)
		if !ok || v == "" {
			return ""
		}
		if !strings.Contains(v, "://") {
			v = "https://" + v
		}
		u, err := url.Parse(v)
		if err != nil {
			return ""
		}
		return asciiLower(u.Hostname())
	}
	return ""
}

// sourceKey returns s, lowercased, when it can be a source key: 1 to 64
// letters, digits, '.', '-' or '_'. "" otherwise.
func sourceKey(s string) string {
	s = asciiLower(s)
	if s == "" || len(s) > 64 {
		return ""
	}
	for i := range len(s) {
		c := s[i]
		if !purlAlpha(c) && !purlDigit(c) && c != '.' && c != '-' && c != '_' {
			return ""
		}
	}
	return s
}
