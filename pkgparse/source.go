package pkgparse

import (
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// A source is the registry or feed a file came from, named by its registry
// key: the vocabulary buildTyped renders package URLs from and domainType
// maps download hosts onto ("npm", "openvsx", "vscode", "fedora", "aur"). One
// file can have several: its package URL names one, and every feed that
// delivered it names another. A site that is no registry is named by its
// registrable domain without the public suffix ("linuxmint" for
// linuxmint.com), and a dataset known by several names by one of them
// (sourceAliases). Every source is canonical: naming it again yields it.

// Source returns the source a package URL names: "npm" for pkg:npm/left-pad,
// "fedora" for pkg:rpm/fedora/curl, "openvsx" for a vscode-extension whose
// repository_url is Open VSX. A distro type's namespace is its distro, so it
// is the source even when no key here spells it ("redhat"); a repository_url
// on a host that names a source outranks the type. "" when purl is not a
// package URL.
func Source(purl string) string {
	return canonicalSource(purlSource(purl))
}

// purlSource is Source before canonicalSource.
func purlSource(purl string) string {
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
	case "edge-extension":
		return "edge"
	case "vscode-extension":
		return "vscode"
	case "brew":
		if strings.HasPrefix(path, "homebrew/cask/") {
			return "homebrew-cask"
		}
		return "homebrew"
	case "ebuild":
		return "gentoo"
	case "nix":
		return "nixpkgs"
	case "powershell":
		return "powershellgallery"
	case "terraform-module":
		return "terraform_modules"
	case "ansible":
		return "ansible_galaxy"
	default:
		return sourceKey(typ)
	}
}

// FeedSource returns the source a delivering feed names: the key of a
// registry host ("open-vsx.org" is "openvsx", "aur.archlinux.org" is "aur"),
// the name of any other site ("linuxmint.com" is "linuxmint"), else the
// feed itself, lowercased ("urlhaus", "triage"). "" for a feed no key could
// spell.
func FeedSource(feed string) string {
	return canonicalSource(feed)
}

// Registry reports whether source is a package registry: one a package URL
// names (Source), as opposed to a corpus, a site or a threat feed. A file a
// package URL names comes from its registry; another feed that delivered it
// only pointed at it, unless that feed is a registry too (a mirror).
func Registry(source string) bool {
	if _, ok := ecosystemType(source); ok {
		return true
	}
	switch source {
	case "vscode", "openvsx", "homebrew-cask", "powershellgallery":
		return true
	default:
		return false
	}
}

// SightingFeed names the sightings source s, as a feed: facet (store) and the
// ?feed= filter spell it: as a source otherwise ("bazaar" is
// "malwarebazaar"), and a news feed cyclotron reads ("cyclotron:<url>") by
// its publisher ("bleepingcomputer", "falhumaid" for falhumaid.github.io,
// "thehackersnews" for feeds.feedburner.com/TheHackersNews). "" for one no
// name could spell. Every feed name is canonical: naming it again yields it.
func SightingFeed(s string) string {
	u, ok := strings.CutPrefix(strings.TrimSpace(s), "cyclotron:")
	if !ok {
		return canonicalSource(s)
	}
	feed, err := url.Parse(u)
	if err != nil {
		return ""
	}
	host := asciiLower(feed.Hostname())
	switch host {
	case "feeds.feedburner.com", "feedproxy.google.com":
		// A relay: the publisher is the feed's path.
		first, _, _ := strings.Cut(strings.Trim(feed.Path, "/"), "/")
		return canonicalSource(first)
	}
	// A publisher's own feed: under a private suffix (github.io), the account
	// that publishes it, unlike a source, where the host's operator counts.
	site, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return canonicalSource(host)
	}
	suffix, _ := publicsuffix.PublicSuffix(site)
	return canonicalSource(strings.TrimSuffix(site, "."+suffix))
}

// canonicalSource names the source s spells: a registry host as its key, any
// other domain as its registrable name without the suffix, and a dataset's
// other names as the one sourceAliases keeps.
func canonicalSource(s string) string {
	s = asciiLower(strings.TrimSpace(s))
	if key, ok := hostSource(s); ok {
		return key
	}
	if strings.Contains(s, ".") {
		s = siteName(s)
	}
	s = sourceKey(s)
	if alias, ok := sourceAliases[s]; ok {
		return alias
	}
	return s
}

// siteName returns the registrable name of host without its suffix:
// "linuxmint" for linuxmint.com, "example" for www.example.co.uk. Only ICANN
// suffixes count, so a host under a private one is named for who runs that
// ("github" for raw.githubusercontent.com and extsentry.github.io). host as
// it is when it is itself a suffix.
func siteName(host string) string {
	suffix, icann := publicsuffix.PublicSuffix(host)
	for !icann {
		_, parent, ok := strings.Cut(suffix, ".")
		if !ok {
			break
		}
		suffix, icann = publicsuffix.PublicSuffix(parent)
	}
	rest, ok := strings.CutSuffix(host, "."+suffix)
	if !ok || rest == "" {
		return host
	}
	return rest[strings.LastIndexByte(rest, '.')+1:]
}

// sourceAliases maps the other names of one source, once canonicalSource has
// stripped their domains, onto the name it keeps. No name it keeps is a key.
var sourceAliases = map[string]string{
	"abuse":                         "abuse.ch", // abuse.ch, datalake.abuse.ch
	"datalake-abuse-ch":             "abuse.ch",
	"backstabbers-knife-collection": "backstabbers",
	"bazaar":                        "malwarebazaar",
	"dartlang":                      "pub",
	"discordapp":                    "discord",
	"github-advisories":             "ghsa",
	"githubassets":                  "github",
	"githubusercontent":             "github",
	"haskell":                       "hackage",
	"linux-malware-samples":         "linux-malware",
	"metacpan":                      "cpan",
	"ossf-malicious-packages":       "ossf",
	"r-project":                     "cran",
	"virussign-samples":             "virussign",
	"vsmarketplace":                 "vscode",
	"vxunderground-inthewild":       "vxug",
	"webshell":                      "webshells",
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
