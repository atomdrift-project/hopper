package pkgparse

import (
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This is the single source of truth for building canonical Package URLs (PURLs,
// see https://github.com/package-url/purl-spec) from the coordinates hopper
// stores. It is dependency-free so it can be shared: forager computes the PURL at
// ingestion, hopper's backfill rebuilds it for older rows, and both must produce
// exactly what fletch (src/registry.rs) parses when it fetches a PURL. We emit
// the purl-spec ratified spellings (chrome-extension, vscode-extension,
// deb/rpm/apk/alpm with the vendor as namespace); fletch accepts both these and
// its older legacy spellings, and the crosscheck_test suite drives every
// generated form through `fletch purl` to prove the two tools read the same
// coordinates — that shared reading is what the bloom's decide_purl matches.

// languageType maps an ecosystem — a registry name or the runtime/language form
// stored in samples.ecosystem (see runtimeMap) — to its PURL type for the
// language registries. Where a language spans registries the dominant one is
// chosen (javascript→npm not jsr, python→pypi not conda), which is the best
// identity a no-provenance row affords. ok is false for anything that is not one
// of these language registries; callers fall through to the richer source-aware
// resolver or leave the PURL empty.
func languageType(ecosystem string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "npm", "javascript", "js", "web", "node", "nodejs":
		return "npm", true
	case "pypi", "pip", "python":
		return "pypi", true
	case "rubygems", "gem", "gems", "ruby":
		return "gem", true
	case "crates", "cargo", "crates.io", "rust":
		return "cargo", true
	case "golang", "go", "gomod", "go-module":
		return "golang", true
	case "maven", "java":
		return "maven", true
	case "nuget", "dotnet", ".net", "csharp", "c#":
		return "nuget", true
	case "packagist", "composer", "php":
		return "composer", true
	case "huggingface", "hf":
		return "huggingface", true
	default:
		return "", false
	}
}

// SourcePURL builds the versioned canonical PURL from a sample's stored ecosystem,
// download domain, package coordinate, and version, across every registry family
// fletch can fetch. It is the one resolver forager (at ingestion), hopper (at
// backfill), and fletch (at fetch) share, so a package has a single identity
// everywhere. Resolution order:
//
//   - VS Code editor extensions resolve openvsx vs the Microsoft marketplace from
//     the domain (the ecosystem column folds both into "vscode").
//   - A known ecosystem value wins next: language registries, app stores
//     (chrome/firefox/wordpress/jetbrains/snap), and distros (debian/arch/…) all
//     name their own PURL type.
//   - The download domain is the fallback and the authority for rows the ecosystem
//     column mislabels (a Debian package tagged "linux"/"macos" still resolves via
//     debian.org).
//
// version may be empty (yielding the version-less identity), as may arch — the
// purl-spec `arch` qualifier value (from [ParseFilename]), emitted only for the
// distro types whose spec defines it (deb/rpm/apk/alpm). Returns ok=false when
// no confident type resolves, leaving the PURL empty rather than emitting one
// fletch could not fetch.
func SourcePURL(ecosystem, domain, name, version, arch string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	dom := strings.ToLower(strings.TrimSpace(domain))

	// VS Code / Open VSX share the ecosystem "vscode"; the registry is only
	// distinguishable by where it was downloaded from.
	if eco == "cursor" {
		return buildTyped(eco, name, version, arch)
	}
	if eco == "vscode" || eco == "openvsx" {
		if dom == "open-vsx.org" {
			return buildTyped("openvsx", name, version, arch)
		}
		return buildTyped("vscode", name, version, arch)
	}

	if typ, ok := ecosystemType(eco); ok {
		return buildTyped(typ, name, version, arch)
	}
	if typ, ok := domainType(dom); ok {
		return buildTyped(typ, name, version, arch)
	}
	return "", false
}

// SourcePURLIdentity returns the version-less purl_base — a package's identity
// across versions, promoted to the indexed samples.purl_base column. It is
// [SourcePURL] with an empty version and no arch: identity is the release
// coordinate, never a particular artifact of it. See there for the resolution
// order.
func SourcePURLIdentity(ecosystem, domain, name string) (string, bool) {
	return SourcePURL(ecosystem, domain, name, "", "")
}

// ecosystemType maps a known samples.ecosystem value to its fletch PURL type: the
// language registries, the app/extension stores, and the OS distros (which name
// their own type). Junk classifiers ("linux", "macos", "datasets", …) are absent
// on purpose so those rows fall through to the download domain.
func ecosystemType(eco string) (string, bool) {
	if t, ok := languageType(eco); ok {
		return t, true
	}
	switch eco {
	// Agent-skill registries are identity-preserving too. ClawHub is its own
	// registry (an invented type, like jetbrains/homebrew); skills.sh entries
	// resolve to their backing repository later via domain/name normalization.
	case "chrome", "firefox", "wordpress", "jetbrains", "snap", "jsr", "conda",
		"hex", "cran", "cpan", "pub", "clojars",
		"arch", "aur", "debian", "ubuntu", "fedora", "opensuse", "rpmfusion",
		"alpine", "wolfi", "netbsd", "freebsd", "openbsd", "clawhub", "skills_sh",
		"terraform", "terraform_modules", "opentofu", "pulumi", "ansible_galaxy",
		"comfyui", "dify", "ollama", "hackage", "luarocks", "appflare",
		"homebrew", "homebrew_cask", "macports", "mozilla", "nixpkgs", "aqua", "asdf", "macupdate",
		"edge", "winget", "scoop", "chocolatey", "portableapps", "powershell_gallery":
		return eco, true
	// GURU is the overlay forager reads; its ebuilds are named as Gentoo's are.
	case "gentoo", "guru":
		return "gentoo", true
	// GitHub-hosted code under every label forager and the walker use for it
	// (release downloads, actions, repo archives, agent plugins pinned to a
	// commit, and the samples.ecosystem value they all normalize to). The
	// identity is the repository — the pkg:github type fletch fetches as a
	// source archive.
	case "github", "github_repo", "github_actions", "github_release", "agent_plugins":
		return "github", true
	// A repository on any other host (GitLab, Codeberg, sourcehut, a
	// self-hosted forge): pkg:git, named by host and path.
	case "git_repo":
		return "git", true
	// Container images under both forager registry labels ("docker" for the
	// Docker Hub goodfeed, "oci" for ghcr/quay/generic refs) → the ratified
	// pkg:oci type, host-qualified via repository_url.
	case "oci", "docker":
		return "oci", true
	default:
		return "", false
	}
}

// domainType maps a download domain (the eTLD+1 stored in samples.domain) to a
// fletch PURL type. It is the authority for rows the ecosystem column mislabels.
// Registrable-domain collisions that can't be told apart here (aur vs the official
// Arch repos both live at archlinux.org) resolve to the more general type.
func domainType(dom string) (string, bool) {
	switch dom {
	case "npmjs.org", "npmjs.com":
		return "npm", true
	case "jsr.io":
		return "jsr", true
	case "pypi.org", "pythonhosted.org":
		return "pypi", true
	case "anaconda.org":
		return "conda", true
	case "rubygems.org":
		return "gem", true
	case "crates.io":
		return "cargo", true
	case "golang.org", "go.dev":
		return "golang", true
	case "maven.org":
		return "maven", true
	case "nuget.org":
		return "nuget", true
	case "packagist.org":
		return "composer", true
	case "hex.pm":
		return "hex", true
	case "huggingface.co":
		return "huggingface", true
	case "ollama.com":
		return "ollama", true
	case "open-vsx.org":
		return "openvsx", true
	case "visualstudio.com", "vsassets.io":
		return "vscode", true
	case "mozilla.org":
		return "firefox", true
	case "wordpress.org":
		return "wordpress", true
	case "archlinux.org":
		return "arch", true
	case "debian.org":
		return "debian", true
	case "ubuntu.com":
		return "ubuntu", true
	case "fedoraproject.org":
		return "fedora", true
	case "opensuse.org":
		return "opensuse", true
	case "alpinelinux.org":
		return "alpine", true
	case "wolfi.dev":
		return "wolfi", true
	case "netbsd.org":
		return "netbsd", true
	case "freebsd.org":
		return "freebsd", true
	case "openbsd.org":
		return "openbsd", true
	case "brew.sh":
		return "homebrew", true
	case "snapcraft.io":
		return "snap", true
	case "github.com":
		return "github", true
	case "docker.com", "docker.io":
		return "oci", true
	case "clawhub.ai":
		return "clawhub", true
	case "skills.sh":
		return "skills_sh", true
	case "terraform.io":
		return "terraform", true
	case "opentofu.org":
		return "opentofu", true
	case "pulumi.com":
		return "pulumi", true
	case "ansible.com":
		return "ansible_galaxy", true
	case "comfy.org":
		return "comfyui", true
	case "dify.ai":
		return "dify", true
	default:
		return "", false
	}
}

// buildTyped renders a PURL for an already-resolved registry key, in the
// spec-compliant / common-practice form we generate (the canonicalizer below
// folds our older non-spec spellings onto these). The key names a registry;
// the emitted PURL type follows the purl-spec where one exists — deb/rpm/apk/alpm
// with the distro as namespace, chrome-extension, vscode-extension (Open VSX via a
// repository_url qualifier) — and an invented type where the spec defines none
// (firefox, wordpress, jetbrains, snap, scoop, the BSDs). arch is emitted as
// the spec's `arch` qualifier on the distro types that define it; every other
// type ignores it.
//
// What it returns is canonical and allowed by the type, whatever the cases
// below leave undone: a name that is not the store's shape gets no PURL, since
// a trimmed one would be some other package's.
func buildTyped(key, name, version, arch string) (string, bool) {
	purl, ok := renderTyped(key, name, version, arch)
	if !ok {
		return "", false
	}
	purl = CanonicalizePURL(purl)
	return purl, purlTypeAllows(purl)
}

// renderTyped is buildTyped before the type's own rules.
func renderTyped(key, name, version, arch string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	switch key {
	case "npm", "jsr":
		// Scoped packages: "@scope/name" -> namespace "@scope".
		if scope, pkg, found := strings.Cut(name, "/"); found && strings.HasPrefix(name, "@") {
			return renderPURL(key, scope, pkg, version, ""), true
		}
		return renderPURL(key, "", name, version, ""), true
	case "pypi":
		// PEP 503: the registry's own name equivalence (lowercase, separator
		// runs collapsed), so every spelling of a project shares one identity.
		return renderPURL(key, "", pep503(name), version, ""), true
	case "maven":
		group, artifact, found := strings.Cut(name, ":")
		if !found || group == "" || artifact == "" {
			return "", false
		}
		return renderPURL(key, group, artifact, version, ""), true
	case "composer":
		vendor, pkg, found := strings.Cut(asciiLower(name), "/")
		if !found || vendor == "" || pkg == "" {
			return "", false
		}
		return renderPURL(key, vendor, pkg, version, ""), true
	case "golang":
		if i := strings.LastIndex(name, "/"); i > 0 {
			return renderPURL(key, name[:i], name[i+1:], version, ""), true
		}
		return renderPURL(key, "", name, version, ""), true
	case "huggingface", "luarocks":
		if owner, model, found := strings.Cut(name, "/"); found {
			return renderPURL(key, owner, model, version, ""), true
		}
		return renderPURL(key, "", name, version, ""), true
	case "ollama":
		// A community model is namespace/model, exactly; the version is the
		// hash forager takes of its tags' manifest digests. Official
		// "library/" models are not foraged and get no identity here.
		ns, model, found := strings.Cut(name, "/")
		if !found || ns == "" || model == "" || ns == "library" || strings.ContainsAny(model, "/@?#") {
			return "", false
		}
		return renderPURL(key, ns, model, version, ""), true
	case "github", "terraform":
		// Exactly two slash-separated segments (owner/repo or namespace/type),
		// both case-insensitive. A bare name or extra path segments has no
		// certain identity — emit nothing rather than a coordinate fletch
		// would fetch as the wrong package.
		return renderLowerSegments(key, name, version, 2, 2)

	case "git":
		return buildGitPURL(name, version)

	case "skills_sh":
		return buildSkillsSHPURL(name, version)

	case "terraform_modules":
		return renderLowerSegments("terraform-module", name, version, 3, 3)

	case "opentofu":
		return renderLowerSegments("opentofu", name, version, 2, 3)

	case "pulumi", "clawhub":
		// Optional owner/name (or bare name when no publisher is known),
		// both case-insensitive.
		return renderLowerSegments(key, name, version, 1, 2)

	case "ansible_galaxy":
		ns, col, found := strings.Cut(name, "/")
		if !found {
			ns, col, found = strings.Cut(name, ".")
		}
		if !found || ns == "" || col == "" || strings.ContainsAny(col, "/.") {
			return "", false
		}
		return renderPURL("ansible", asciiLower(ns), asciiLower(col), version, ""), true

	case "dify":
		// A Dify plugin is org/name, both halves required: the marketplace
		// resolves a version only under its owning org, which it accepts
		// only in lowercase.
		org, plugin, found := strings.Cut(name, "/")
		if !found || org == "" || plugin == "" || strings.Contains(plugin, "/") {
			return "", false
		}
		return renderPURL(key, asciiLower(org), plugin, version, ""), true

	case "oci":
		// The ratified pkg:oci type (purl-spec types/oci-definition.json): the
		// bare image name, lowercased, no namespace; the registry-qualified
		// repository path rides the repository_url qualifier — slashes
		// percent-encoded per the standard's character-encoding clause (':'
		// is never encoded) — so docker.io/library/nginx and ghcr.io/evil/nginx
		// stay distinct identities. Bare and un-namespaced refs normalize onto
		// Docker Hub's implied coordinates ("nginx" → docker.io/library/nginx),
		// matching forager's docker goodfeed and osm's container reports. The
		// spec reserves version for the sha256:… digest; a mutable tag rides
		// the tag qualifier instead (lexicographic key order: repository_url
		// before tag).
		return buildOCIPURL(name, version)

	// Editor extensions → the ratified pkg:vscode-extension type; Open VSX is the
	// same type distinguished by a repository_url qualifier (it defaults to the
	// Microsoft marketplace). Id is "publisher.name" (marketplace) or
	// "publisher/name" (Open VSX), lowercased to canonical form.
	// Cursor's marketplace is told apart likewise: it serves the same extensions,
	// and builds neither of the others has under the same version.
	case "vscode", "openvsx", "cursor":
		pub, ext := splitExtensionID(name)
		return renderPURL("vscode-extension", pub, ext, version, marketplaces[key]), true

	// Chrome Web Store → the ratified pkg:chrome-extension type (no namespace).
	case "chrome":
		return renderPURL("chrome-extension", "", lastSegment(name), version, ""), true

	default:
		// Distros → the spec deb/rpm/apk/alpm types with the distro as
		// namespace (the AUR is its own alpm namespace, pkg:alpm/aur/<name>,
		// which fletch routes to the AUR RPC), carrying the artifact's
		// architecture as the spec's `arch` qualifier when known.
		if d, ok := distroSpec(key); ok {
			return d.render(name, version, arch), true
		}
		if st, ok := storeTypes[key]; ok {
			return st.render(name, version)
		}
		// Everything named by its key: registries whose type is the key
		// (gem/cargo/nuget/hex/cran/cpan/pub/conda/hackage), and the stores the
		// spec doesn't cover (firefox, wordpress, jetbrains, snap, the BSDs,
		// macports, scoop, …). A name in parts keeps them: a Clojars library's
		// group and a BSD port's category tell it from others of its name.
		return renderNamed(key, "", name, version)
	}
}

// renderLowerSegments splits name into between minParts and maxParts non-empty
// "/"-separated segments, lowercases every segment, and renders the last as the
// package name and any preceding segments as the namespace.
func renderLowerSegments(typ, name, version string, minParts, maxParts int) (string, bool) {
	parts := strings.Split(name, "/")
	if len(parts) < minParts || len(parts) > maxParts || slices.Contains(parts, "") {
		return "", false
	}
	last := len(parts) - 1
	ns := asciiLower(strings.Join(parts[:last], "/"))
	return renderPURL(typ, ns, asciiLower(parts[last]), version, ""), true
}

// buildSkillsSHPURL names a skills.sh skill, owner/repo[/skill], by the GitHub
// repository it installs from (see forager's DownloadSkillsSH): the repo archive
// is the artifact that gets hashed, so skills sharing a repo share bytes and
// correctly share the repo's pkg:github identity.
//
// One a website serves itself is site/<host>/<skill>. It has no repository and
// no registry, so the host is its namespace, under an invented type.
func buildSkillsSHPURL(name, version string) (string, bool) {
	parts := strings.SplitN(name, "/", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	if parts[0] != "site" {
		return renderPURL("github", asciiLower(parts[0]), asciiLower(parts[1]), version, ""), true
	}
	if len(parts) < 3 || parts[2] == "" || strings.Contains(parts[2], "/") {
		return "", false
	}
	return renderPURL("agent-skill", asciiLower(parts[1]), parts[2], version, ""), true
}

func buildOCIPURL(name, version string) (string, bool) {
	ref := asciiLower(name)
	if first, _, ok := strings.Cut(ref, "/"); !ok || !strings.ContainsAny(first, ".:") {
		if !strings.Contains(ref, "/") {
			ref = "library/" + ref
		}
		ref = "docker.io/" + ref
	}
	img := lastSegment(ref)
	if img == "" {
		return "", false
	}
	qualifier := "repository_url=" + escapePURL(ref)
	digest := ""
	if v := strings.TrimSpace(version); v != "" {
		if strings.HasPrefix(strings.ToLower(v), "sha256:") {
			digest = asciiLower(v)
		} else {
			qualifier += "&tag=" + escapePURL(v)
		}
	}
	return renderPURL("oci", "", img, digest, qualifier), true
}

// storeType renders the packages of a store whose PURL type is not its key.
type storeType struct {
	typ       string
	namespace string // one every package shares, such as Homebrew's cask tap
	pair      bool   // names are two parts, "owner/repo", and need both
}

// storeTypes spells those types as the spec does where it registers one (brew),
// holds the name for one (ebuild, nix) or has one proposed (powershell), and
// Edge's after chrome-extension.
var storeTypes = map[string]storeType{
	"aqua":     {typ: "aqua", pair: true},
	"edge":     {typ: "edge-extension"},
	"gentoo":   {typ: "ebuild", pair: true},
	"homebrew": {typ: "brew"},
	// A cask may share a formula's name; its tap tells the two apart.
	"homebrew_cask":      {typ: "brew", namespace: "homebrew/cask"},
	"mozilla":            {typ: "firefox"},
	"nixpkgs":            {typ: "nix", namespace: "nixpkgs"},
	"powershell_gallery": {typ: "powershell"},
}

func (t storeType) render(name, version string) (string, bool) {
	if t.pair && (strings.Count(name, "/") != 1 || strings.ContainsAny(name, "@?#")) {
		return "", false
	}
	return renderNamed(t.typ, t.namespace, name, version)
}

// renderNamed renders a store's name, whose parts before the last "/" are its
// namespace, in place of the one given. It refuses a name with an empty part.
func renderNamed(typ, namespace, name, version string) (string, bool) {
	if slices.Contains(strings.Split(name, "/"), "") {
		return "", false
	}
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		namespace, name = name[:i], name[i+1:]
	}
	return renderPURL(typ, namespace, name, version, ""), true
}

// distroPURL is the purl-spec rendering of a distro registry key: the type, the
// namespace (the distro/vendor the spec places there), an optional qualifier, and
// whether the spec lowercases the package name.
type distroPURL struct {
	typ       string // deb, rpm, apk, or alpm
	namespace string // the vendor: debian, fedora, arch, …
	qualifier string // optional, e.g. the AUR's repository_url
	// lowerName is true where the spec says the name is case-insensitive and must
	// be lowercased (deb, apk, alpm). rpm is deliberately excluded: its spec marks
	// the name case-sensitive.
	lowerName bool
}

// distroSpec maps a distro registry key to its purl-spec rendering: Debian-family
// → deb, RPM-family → rpm, Alpine-family → apk, Arch-family → alpm. The AUR is
// carried as its own alpm namespace (pkg:alpm/aur/<name>): distinguishing it from
// the official repos is what the namespace is for, and the bare name is what the
// AUR RPC and fletch's fetcher key on. (We previously emitted the arch vendor
// plus a repository_url qualifier; the canonicalizer folds that spelling onto
// this one.)
func distroSpec(key string) (distroPURL, bool) {
	switch key {
	case "debian":
		return distroPURL{"deb", "debian", "", true}, true
	case "ubuntu":
		return distroPURL{"deb", "ubuntu", "", true}, true
	case "fedora":
		return distroPURL{"rpm", "fedora", "", false}, true
	case "opensuse":
		return distroPURL{"rpm", "opensuse", "", false}, true
	case "rpmfusion":
		return distroPURL{"rpm", "rpmfusion", "", false}, true
	case "arch":
		return distroPURL{"alpm", "arch", "", true}, true
	case "aur":
		return distroPURL{"alpm", "aur", "", true}, true
	case "alpine":
		return distroPURL{"apk", "alpine", "", true}, true
	case "wolfi":
		return distroPURL{"apk", "wolfi", "", true}, true
	default:
		return distroPURL{}, false
	}
}

// distroName renders a distro package name per the type's spec: the bare package
// (any vendor path dropped), lowercased where the spec requires it.
func (d distroPURL) name(raw string) string {
	name := lastSegment(raw)
	if d.lowerName {
		return purlLower(name)
	}
	return name
}

// render renders a distro package PURL, placing `arch` before any other
// qualifier key to preserve the spec's canonical key order.
func (d distroPURL) render(name, version, arch string) string {
	q := d.qualifier
	if arch != "" {
		if q != "" {
			q = "arch=" + arch + "&" + q
		} else {
			q = "arch=" + arch
		}
	}
	return renderPURL(d.typ, d.namespace, d.name(name), version, q)
}

// CanonicalizePURL rewrites a PURL onto the spec/common-practice form we generate,
// folding the non-spec spellings we emitted before (and that fletch still fetches)
// so old and new identities compare equal: pkg:chrome→chrome-extension,
// pkg:vscode/pub/name & pkg:openvsx/pub/name→vscode-extension (Open VSX keeping its
// repository_url qualifier), the bare distro types pkg:debian|arch|fedora|…→
// deb/rpm/apk/alpm with the distro namespace, and both AUR spellings (bare
// pkg:aur/<name> and the vendor-plus-qualifier
// pkg:alpm/arch/<name>?repository_url=…aur.archlinux.org)→pkg:alpm/aur/<name>,
// the AUR as its own alpm namespace. For the spec distro types (deb/rpm/apk/alpm)
// it lowercases the vendor namespace (case-insensitive per spec) and recovers a
// missing one from the distro=<vendor>-<release> qualifier (see [distroPath]).
// It also repairs the non-spec "?qualifiers@version" ordering older exports
// composed (purl_base || '@' || version glued the version after a
// qualifier-bearing base), restoring the spec "@version?qualifiers" order.
// Inputs already in canonical form, or of a type we don't remap, are returned
// unchanged. A string that isn't a PURL is returned as-is.
func CanonicalizePURL(purl string) string {
	out := encodePURLPath(canonicalizePURL(purl))
	// Conservative in what we emit. The purl-spec's type definitions say which
	// coordinates can exist at all — pypi has no namespace, a chrome extension
	// id is 32 letters a-p — and a string that violates one has no canonical
	// form to fold onto. Rewriting it anyway (lowercasing the type, say) mints
	// a key for a package that cannot exist, and every consumer that looks it
	// up misses. fletch's purl::normalize refuses these outright; this returns
	// the input untouched, which is the same statement in a function that has
	// no way to say "no".
	//
	// Liberal in what we accept: this runs on the CANONICAL form, not the raw
	// input, so every legacy spelling still folds first. "pkg:aur/yay?
	// repository_url=…aur.archlinux.org" becomes "pkg:alpm/aur/yay" and passes;
	// only what is still invalid after folding is refused.
	if !purlTypeAllows(out) {
		return strings.TrimSpace(purl)
	}
	return out
}

// encodePURLPath percent-encodes the coordinate path, leaving the '/' segment
// separators literal.
//
// The spec requires non-ASCII to be UTF-8 encoded and then percent-encoded, so
// "pkg:npm/Ünicode" and "pkg:npm/%C3%9Cnicode" are one package; passing the raw
// bytes through made them two keys. It runs on the canonical output rather than
// the input so every type-specific fold (case, PEP 503, distro namespaces) has
// already happened — encoding first would hide those letters behind %XX where
// the folds could not see them.
//
// Decoding each segment before re-encoding keeps it idempotent, and a segment
// with a malformed escape is left alone rather than mangled further.
func encodePURLPath(purl string) string {
	if len(purl) < 4 || !strings.EqualFold(purl[:4], "pkg:") {
		return purl
	}
	typ, rest, ok := strings.Cut(strings.TrimLeft(purl[4:], "/"), "/")
	if !ok || !validPurlType(typ) {
		// canonicalizePURL already returned this purl untouched because it
		// has no canonical form (here, no real type — the split above would
		// otherwise read into the path or a qualifier value as if it were
		// one). Encoding a piece of that pass-through would half-rewrite
		// something the caller already decided was invalid.
		return purl
	}
	path, tail := rest, ""
	if i := strings.IndexAny(rest, "@?"); i >= 0 {
		path, tail = rest[:i], rest[i:]
	}
	if !purlPathNeedsEncoding(path) {
		return purl
	}
	segments := strings.Split(path, "/")
	for i, seg := range segments {
		decoded, ok := unescapePURL(seg)
		if !ok {
			continue
		}
		segments[i] = escapePURL(decoded)
	}
	return "pkg:" + typ + "/" + strings.Join(segments, "/") + tail
}

// purlPathNeedsEncoding reports whether any byte of the path is neither a
// segment separator nor already canonical, so the common all-ASCII path costs
// one scan and no allocation.
func purlPathNeedsEncoding(path string) bool {
	for i := range len(path) {
		if c := path[i]; c != '/' && c != '%' && !purlUnreserved(c) {
			return true
		}
	}
	return false
}

// validPurlType reports whether typ is a syntactically valid PURL type token:
// spec grammar is one ASCII letter followed by letters, digits, '.', or '-'.
// Mirrors fletch's valid_type; without this a purl with no real '/' before
// its qualifiers or version (e.g. "pkg:/lodash?repository_url=https://…")
// reads everything up to the first accidental '/' — inside the qualifier
// value — as the type instead of being refused.
func validPurlType(typ string) bool {
	if typ == "" || !purlAlpha(typ[0]) {
		return false
	}
	for i := range len(typ) {
		if c := typ[i]; !purlAlpha(c) && !purlDigit(c) && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func purlAlpha(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func purlDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

// purlTypeAllows reports whether a canonical PURL satisfies its type's
// definition. It mirrors fletch's apply_type_rules; the two must agree, because
// a coordinate one tool keys and the other refuses is a lookup that silently
// finds nothing.
func purlTypeAllows(purl string) bool {
	if len(purl) < 4 || !strings.EqualFold(purl[:4], "pkg:") {
		return true // not ours to judge; canonicalizePURL passed it through
	}
	typ, rest, ok := strings.Cut(purl[4:], "/")
	if !ok {
		return true
	}
	path, tail := rest, ""
	if i := strings.IndexAny(rest, "@?"); i >= 0 {
		path, tail = rest[:i], rest[i:]
	}
	namespace, name := "", path
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		namespace, name = path[:i], path[i+1:]
	}

	switch purlNamespaceRequirement(typ) {
	case purlNamespaceRequired:
		// The spec's rpm note says a missing repository is implied by `distro`,
		// and this project recovers an AUR namespace from repository_url the
		// same way, so neither counts as a missing namespace.
		if namespace == "" && !recoverableDistroNamespace(typ, tail) {
			return false
		}
	case purlNamespaceForbidden:
		if namespace != "" {
			return false
		}
	default:
		// purlNamespaceOptional: either spelling is a valid coordinate.
	}

	switch typ {
	case "chrome-extension":
		// A Chrome Web Store id is exactly 32 characters drawn from a-p, and a
		// store version is one to four dot-separated numbers.
		if len(name) != 32 {
			return false
		}
		for i := range len(name) {
			if name[i] < 'a' || name[i] > 'p' {
				return false
			}
		}
		if v, _, _ := strings.Cut(strings.TrimPrefix(tail, "@"), "?"); strings.HasPrefix(tail, "@") {
			if !chromeVersionShape(v) {
				return false
			}
		}
	case "cpan":
		// A distribution name uses dashes; "::" spells a module, not a release.
		if strings.Contains(name, "::") {
			return false
		}
	case "julia":
		if _, _, found := cutQualifier(tail, "uuid"); !found {
			return false
		}
	case "swid":
		if _, _, found := cutQualifier(tail, "tag_id"); !found {
			return false
		}
	default:
		// No per-type shape rule beyond the namespace check above.
	}
	return true
}

const (
	purlNamespaceOptional  = 0
	purlNamespaceRequired  = 1
	purlNamespaceForbidden = -1
)

// purlNamespaceRequirement is the purl-spec type definitions' namespace rule.
// Kept as one table so it can be diffed against fletch's twin by eye.
//
// One deliberate departure, shared with fletch: the spec marks golang's
// namespace required, which leaves no spelling for a module whose path is a
// single segment — tailscale.com, gioui.org, goji.io, collectd.org, go.m3o.com
// are all real and all fetch from the proxy. The generator above already
// emits them with an empty namespace; refusing them here (2026-09-05, twenty
// times a day from the precache) meant a coordinate this package produced was
// one fletch would not look up. So golang is optional: absent, the name is
// the whole module path.
func purlNamespaceRequirement(typ string) int {
	switch typ {
	case "agent-skill", "alpm", "ansible", "apk", "aqua", "bitbucket", "composer", "deb", "ebuild", "git", "github",
		"huggingface", "maven", "nix", "ollama", "opentofu", "qpkg", "rpm", "spack", "swift",
		"terraform", "terraform-module", "virtual", "vscode-extension":
		return purlNamespaceRequired
	case "bazel", "bitnami", "cargo", "chrome-extension", "cocoapods", "conda", "cran",
		"edge-extension", "gem", "hackage", "julia", "mlflow", "nuget", "oci", "opam", "otp", "pub",
		"pypi", "vcpkg":
		return purlNamespaceForbidden
	default:
		return purlNamespaceOptional
	}
}

// recoverableDistroNamespace reports whether a missing distro namespace is
// implied by a qualifier rather than absent.
func recoverableDistroNamespace(typ, tail string) bool {
	if val, _, found := cutQualifier(tail, "distro"); found {
		vendor, _, _ := strings.Cut(val, "-")
		if d, ok := distroSpec(vendor); ok && d.typ == typ {
			return true
		}
	}
	if typ == "alpm" {
		if val, _, found := cutQualifier(tail, "repository_url"); found &&
			isAURRepositoryURL(val) {
			return true
		}
	}
	return false
}

// isAURRepositoryURL reports whether a repository_url qualifier value (in
// its percent-encoded spelling) is hosted on the AUR. It mirrors fletch's
// url_host_is: the host must be aur.archlinux.org, not merely mention it. A
// substring test let "https://evil.example/aur.archlinux.org" or
// "https://aur.archlinux.org@evil.example" fold onto the genuine AUR
// package's key.
func isAURRepositoryURL(val string) bool {
	decoded, ok := unescapePURL(val)
	if !ok {
		return false
	}
	u, err := url.Parse(decoded)
	return err == nil && strings.EqualFold(u.Hostname(), "aur.archlinux.org")
}

// chromeVersionShape reports whether v is a Chrome Web Store version: one to
// four dot-separated runs of digits.
func chromeVersionShape(v string) bool {
	if v == "" {
		return true // no version at all is fine; an empty one is not a version
	}
	segments := strings.Split(v, ".")
	if len(segments) > 4 {
		return false
	}
	for _, s := range segments {
		if s == "" {
			return false
		}
		for i := range len(s) {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
	}
	return true
}

// splitPurlCoordinate splits rest — everything after "pkg:<type>/" — into the
// canonical path (namespace/name, with a literal '@' scope already folded to
// its escaped spelling) and tail ("@version?qualifiers", qualifier values
// already canonicalized), or reports ok=false when rest names no coordinate
// fletch would accept either. typ is already lowercased.
func splitPurlCoordinate(typ, rest string) (path, tail string, ok bool) {
	// Split the remainder into the coordinate (namespace/name@version) and the
	// qualifier tail at the last '?', mirroring fletch's
	// parse_purl_components: a second raw '?' left earlier in the coordinate
	// is not data (it would have to be percent-encoded to be), so that shape
	// has no canonical form either.
	coordinate, qualifiers, hasQualifiers := rest, "", false
	if i := strings.LastIndexByte(rest, '?'); i >= 0 {
		coordinate, qualifiers, hasQualifiers = rest[:i], rest[i+1:], true
		if strings.Contains(coordinate, "?") {
			return "", "", false
		}
	}

	// Split the version off the coordinate the way fletch's split_version
	// does: at the rightmost '@', except that a coordinate never starts with
	// its version, so a leading '@' opens a scope ("@babel/core", for any
	// type) and the version can only follow the '/' that closes it. A scope
	// that is never closed has no canonical form.
	coordinate = strings.Trim(coordinate, "/")
	start := 0
	if strings.HasPrefix(coordinate, "@") {
		slash := strings.IndexByte(coordinate, '/')
		if slash < 0 {
			return "", "", false
		}
		start = slash + 1
	}
	path = coordinate
	var version string
	hasVersion := false
	if i := strings.LastIndexByte(coordinate[start:], '@'); i >= 0 {
		path, version, hasVersion = coordinate[:start+i], coordinate[start+i+1:], true
	}

	// Repair the non-spec "?repository_url=<origin>@version" ordering one
	// producer emitted, only when the coordinate has no version of its own
	// (an empty "name@" counts as one, as it does for fletch).
	if !hasVersion && hasQualifiers {
		if quals, v, found := misplacedVersion(qualifiers); found {
			qualifiers, version = quals, v
		}
	}

	path = strings.Trim(path, "/")
	// A degenerate coordinate (empty type or name) has no canonical form —
	// the Rust twin (fletch's purl::normalize) rejects these outright — so
	// report failure rather than half-rewriting it.
	if typ == "" || path == "" {
		return "", "", false
	}
	// Fold a literal scope onto the escaped spelling renderPURL produces, so
	// a purl this package generated and one pasted in by hand are the same
	// key. Like fletch's purl::normalize this applies to every type, since
	// the split above reads a leading '@' as a scope whatever the type is.
	if scope, found := strings.CutPrefix(path, "@"); found {
		path = "%40" + scope
	}
	// An empty version ("pkg:npm/x@") is the same as no version at all, so it
	// never reaches here as a non-empty string; only a real version adds the
	// '@' back.
	if version != "" {
		tail = "@" + version
	}
	if qualifiers != "" {
		tail += "?" + qualifiers
	}
	// Qualifier values arrive in whatever spelling the producer used; fold them
	// onto the canonical encoding before any branch inspects or rebuilds the
	// tail, so every return path below emits one spelling.
	return path, canonicalQualifiers(tail), true
}

// misplacedVersion mirrors fletch's misplaced_version: the version one
// producer appended after the qualifiers of a PURL whose last qualifier was a
// repository_url naming a bare registry origin
// ("…?repository_url=https://aur.archlinux.org@1.0-1"). It returns the
// qualifiers without it, and the version.
//
// Only that exact shape is read as a version. Anywhere else a trailing "@…"
// belongs to a qualifier value: the userinfo of a URL
// ("vcs_url=git+ssh://git@github.com") or a revision
// ("vcs_url=…/repo.git@4345abcd").
func misplacedVersion(qualifiers string) (rest, version string, ok bool) {
	at := strings.LastIndexByte(qualifiers, '@')
	if at < 0 {
		return "", "", false
	}
	rest, version = qualifiers[:at], qualifiers[at+1:]
	origin, found := strings.CutPrefix(rest[strings.LastIndexByte(rest, '&')+1:], "repository_url=")
	if !found {
		return "", "", false
	}
	host, found := strings.CutPrefix(origin, "https://")
	if !found {
		host, found = strings.CutPrefix(origin, "http://")
	}
	if !found || !strings.Contains(host, ".") {
		return "", "", false
	}
	for i := range len(host) {
		if c := host[i]; (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '-' {
			return "", "", false
		}
	}
	if version == "" || version[0] < '0' || version[0] > '9' || strings.ContainsAny(version, "=&/") {
		return "", "", false
	}
	return rest, version, true
}

// splitOpenBSDFile splits an OpenBSD package file's name, escaped or not, into
// the package's name and its version: "curl-8.10.1" is curl at 8.10.1. By
// packages-specs(7) the version starts at the first digit after a hyphen, so no
// package is named that. A flavor stays with the version ("2.1p1-nbs"), since
// it tells two builds of one version apart. version is "" when name holds none.
func splitOpenBSDFile(name string) (pkg, version string) {
	for i := 1; i < len(name)-1; i++ {
		if name[i] == '-' && purlDigit(name[i+1]) {
			return name[:i], name[i+1:]
		}
	}
	return name, ""
}

// samePart reports whether two parts of a PURL's path, escaped or not, say the
// same thing.
func samePart(a, b string) bool {
	a, okA := unescapePURL(a)
	b, okB := unescapePURL(b)
	return okA && okB && a == b
}

// typeAlias is what another name for a type folds onto.
type typeAlias struct {
	typ              string
	namespace        string // replaces the coordinate's own, when set
	defaultNamespace string // prepended only when the coordinate has no namespace
	qualifier        string // added when the coordinate has none of its key
}

// typeAliases maps the names a store goes by onto the type its packages are
// keyed under: forager's own registry names, which it wrote as types until
// 2026-12-19, and those other tools write (Syft's portage and
// wordpress-plugin). What is accepted is generous so that what is stored can
// be one spelling. fletch's fold_legacy is its twin; the crosscheck tests hold
// the two together.
var typeAliases = map[string]typeAlias{
	"ansible-galaxy":    {typ: "ansible"},
	"cask":              {typ: "brew", namespace: "homebrew/cask"},
	"choco":             {typ: "chocolatey"},
	"crates":            {typ: "cargo"},
	"cursor":            {typ: "vscode-extension", qualifier: cursorQualifier},
	"edge":              {typ: "edge-extension"},
	"firefox-addon":     {typ: "firefox"},
	"galaxy":            {typ: "ansible"},
	"gentoo":            {typ: "ebuild"},
	"go":                {typ: "golang"},
	"homebrew":          {typ: "brew"},
	"homebrew-cask":     {typ: "brew", namespace: "homebrew/cask"},
	"mozilla":           {typ: "firefox"},
	"nixpkgs":           {typ: "nix", defaultNamespace: "nixpkgs"},
	"open-tofu":         {typ: "opentofu"},
	"packagist":         {typ: "composer"},
	"pip":               {typ: "pypi"},
	"portage":           {typ: "ebuild"},
	"powershellgallery": {typ: "powershell"},
	"psgallery":         {typ: "powershell"},
	"rubygems":          {typ: "gem"},
	"terraform-modules": {typ: "terraform-module"},
	"tofu":              {typ: "opentofu"},
	"wordpress-plugin":  {typ: "wordpress"},
}

func canonicalizePURL(purl string) string {
	// The `pkg` scheme and the type are case-insensitive per spec (and pasted
	// purls arrive padded), so fold their case and trim before anything else —
	// matching fletch's purl::normalize, which must produce identical output.
	purl = strings.TrimSpace(purl)
	if len(purl) < 4 || !strings.EqualFold(purl[:4], "pkg:") {
		return purl
	}
	// A body that opens with one or more '/' (a stray "pkg:///fedora/curl")
	// carries no data in them — mirrors fletch's body.trim_start_matches('/')
	// — so they're noise to strip before the first '/' is taken as the type
	// boundary, not an empty type with the real type pushed into the path.
	body := strings.TrimLeft(purl[4:], "/")
	typ, rest, ok := strings.Cut(body, "/")
	if !ok {
		return purl
	}
	// A type is a spec token, not free text: fletch's valid_type refuses
	// anything else, so a purl with no '/' before its first qualifier or
	// version — the "type" split above then grabbing "name?key=value…:" —
	// has no canonical form. Checked before the fold below since case does
	// not change which bytes qualify.
	if !validPurlType(typ) {
		return purl
	}
	typ = asciiLower(typ)

	path, tail, ok := splitPurlCoordinate(typ, rest)
	if !ok {
		return purl
	}
	if alias, ok := typeAliases[typ]; ok {
		typ = alias.typ
		if alias.namespace != "" {
			path = alias.namespace + "/" + lastSegment(path)
		} else if alias.defaultNamespace != "" && !strings.Contains(path, "/") {
			path = alias.defaultNamespace + "/" + path
		}
		tail = addQualifier(tail, alias.qualifier)
	}
	if group, artifact, ok := strings.Cut(path, "/"); ok && typ == "clojars" && samePart(group, artifact) {
		path = artifact // Clojars writes a library whose group is its own name once
	}
	if typ == "openbsd" && !strings.Contains(path, "/") { // a port's directory is no package file
		name, version := splitOpenBSDFile(path)
		if decoded, ok := unescapePURL(version); ok && version != "" && !strings.HasPrefix(tail, "@") {
			tail = "@" + escapePURL(decoded) + tail
		}
		path = name
	}

	switch typ {
	// The extension types are case-insensitive per spec (store ids are
	// lowercase), so their bodies are lowercased — matching buildTyped and
	// fletch's purl::normalize. The ratified spellings are handled alongside
	// the legacy ones so an already-ratified input still gets its case folded.
	case "chrome", "chrome-extension":
		return "pkg:chrome-extension/" + asciiLower(lastSegment(path)) + tail
	case "vscode", "vscode-extension":
		return "pkg:vscode-extension/" + asciiLower(path) + tail
	case "openvsx":
		return "pkg:vscode-extension/" + asciiLower(path) + addQualifier(tail, openVSXQualifier)
	// PyPI treats '-'/'_'/'.' as one separator and names as case-insensitive
	// (PEP 503, the registry's own equivalence). npm is deliberately NOT
	// folded: legacy mixed-case names were grandfathered in and stay distinct.
	case "pypi":
		return "pkg:pypi/" + pep503(path) + tail
	// The forges and registries whose namespace and name are case-insensitive
	// and lowercased (fletch's LOWER_PATH): GitHub and Bitbucket repositories
	// per spec, composer per spec, Homebrew, Hex and LuaRocks, and Terraform
	// provider addresses, which the registry resolves case-insensitively.
	//
	// The ledger keys sightings, and names, on this output. Without the fold,
	// osm's pkg:github/ZLedgerIaC/IaC never met the sample forager filed as
	// pkg:github/zledgeriac/iac, so the claim cited nothing: 181 sightings on
	// 2026-12-12. The version is a tag or commit and keeps its case. Like fletch,
	// the fold is Unicode-aware (purlLower), though these names are ASCII in
	// practice.
	case "ansible", "bitbucket", "brew", "composer", "edge-extension", "github", "hex",
		"luarocks", "opentofu", "pulumi", "terraform", "terraform-module":
		return "pkg:" + typ + "/" + purlLower(path) + tail
	case "agent-skill", "nix", "qpkg", "yocto":
		if i := strings.LastIndexByte(path, '/'); i >= 0 {
			path = purlLower(path[:i]) + path[i:]
		}
		return "pkg:" + typ + "/" + path + tail
	case "virtual":
		if i := strings.LastIndexByte(path, '/'); i >= 0 {
			path = path[:i+1] + purlLower(path[i+1:])
		}
		if strings.HasPrefix(tail, "@") {
			ver, quals, hasQ := strings.Cut(tail[1:], "?")
			tail = "@" + purlLower(ver)
			if hasQ {
				tail += "?" + quals
			}
		}
		return "pkg:" + typ + "/" + path + tail
	case "deb", "rpm", "apk":
		if out := "pkg:" + typ + "/" + distroPath(typ, path, tail) + tail; out != purl {
			return out
		}
		return purl
	case "alpm":
		vendored := distroPath(typ, path, tail)
		// The AUR is its own alpm namespace: pkg:alpm/aur/<name>. Fold the
		// earlier vendor-plus-qualifier spelling we generated
		// (pkg:alpm/arch/<name>?repository_url=…aur.archlinux.org) onto it,
		// dropping that qualifier. A repository_url naming anything else, and
		// the other alpm namespaces (the official repos), are already
		// canonical.
		if val, rest, found := cutQualifier(tail, "repository_url"); found && isAURRepositoryURL(val) {
			return "pkg:alpm/aur/" + purlLower(lastSegment(vendored)) + rest
		}
		if name, found := strings.CutPrefix(vendored, "aur/"); found {
			return "pkg:alpm/aur/" + purlLower(name) + tail
		}
		if out := "pkg:alpm/" + vendored + tail; out != purl {
			return out
		}
		return purl
	}
	if d, ok := distroSpec(typ); ok {
		ns := d.namespace
		// An AUR repository_url wins over the mapped vendor: a legacy bare
		// type carrying it (pkg:aur/x redundantly, or pkg:arch/x pointing at
		// the AUR) folds onto the aur namespace with the now-redundant
		// qualifier dropped — the same fold the alpm case applies, so a
		// single pass converges to the fixed point.
		if d.typ == "alpm" {
			if val, rest, found := cutQualifier(tail, "repository_url"); found && isAURRepositoryURL(val) {
				ns, tail = "aur", rest
			}
		}
		return "pkg:" + d.typ + "/" + ns + "/" + d.name(path) + addQualifier(tail, d.qualifier)
	}
	if out := "pkg:" + typ + "/" + path + tail; out != purl {
		return out
	}
	return purl
}

// distroPath canonicalizes the vendor namespace of a spec distro type's
// (deb/rpm/apk/alpm) coordinate path. The spec marks the namespace
// case-insensitive and lowercased in canonical form, so an existing vendor is
// lowercased. A *missing* vendor is recovered from a distro=<vendor>-<release>
// qualifier — the spec's rpm note says the repository is implied by `distro` —
// but only when the vendor prefix names a distro this project models for that
// type (fedora-25 → fedora; a bare codename like jessie never matches). The
// qualifier itself is left in place: identity layers strip it downstream.
func distroPath(typ, path, tail string) string {
	// deb, apk and alpm define their name as case-insensitive and lowercase it
	// in canonical form. rpm deliberately does NOT: only its namespace folds,
	// because an rpm name is case sensitive. Applying one rule to all four
	// would either split "pkg:deb/debian/Curl" from "pkg:deb/debian/curl" or
	// merge two distinct rpm packages, so the difference is per type.
	foldName := typ == "deb" || typ == "apk" || typ == "alpm"
	if ns, name, found := strings.Cut(path, "/"); found {
		if foldName {
			name = purlLower(name)
		}
		return purlLower(ns) + "/" + name
	}
	if foldName {
		path = purlLower(path)
	}
	if val, _, found := cutQualifier(tail, "distro"); found {
		vendor, _, _ := strings.Cut(val, "-")
		vendor = asciiLower(vendor)
		if d, ok := distroSpec(vendor); ok && d.typ == typ && d.namespace == vendor {
			return vendor + "/" + path
		}
	}
	return path
}

// VersionlessPURL strips the "@version" from a Package URL, yielding the
// identity form stored in samples.purl_base (e.g. "pkg:npm/lodash@4.17.21" →
// "pkg:npm/lodash"). The version separator is the last '@' before the
// qualifiers; a scoped npm name's '@' sits earlier (or is percent-encoded), so
// it is never mistaken for it. A trailing "@version" *inside* the qualifier
// tail — the non-spec ordering older composers emitted — is stripped too, when
// the chunk after the '@' is free of '='/'&'/'/' and so can't be part of a
// qualifier value.
//
// Of the qualifiers, only repository_url survives: it selects which registry
// the name lives in (Open VSX vs the Microsoft marketplace), which *is*
// identity. Artifact-selection qualifiers an SBOM-style client may stamp on
// (arch, distro, kind, …) select which artifact of a release, not which
// package — keeping them would split purl_base grouping against forager's
// bare coordinates. Mirrors scan's fletch::purl::identity, minus the version.
// Callers wanting a canonical identity compose [CanonicalizePURL] first.
// Empty in, empty out.
func VersionlessPURL(fullPURL string) string {
	body, quals, hasQuals := strings.Cut(fullPURL, "?")
	if i := purlVersionIndex(body); i > 0 {
		body = body[:i]
	}
	if !hasQuals {
		return body
	}
	if i := strings.LastIndexByte(quals, '@'); i > 0 && !strings.ContainsAny(quals[i+1:], "=&/") {
		quals = quals[:i]
	}
	kept := make([]string, 0, 1)
	for q := range strings.SplitSeq(quals, "&") {
		if k, _, _ := strings.Cut(q, "="); strings.EqualFold(k, "repository_url") {
			kept = append(kept, q)
		}
	}
	if len(kept) == 0 {
		return body
	}
	return body + "?" + strings.Join(kept, "&")
}

// purlVersionIndex returns the index within body — a PURL with its qualifier
// tail already removed — of the '@' separating the version from the name, or
// -1 when the coordinate is versionless. Only an '@' inside the final name
// segment is that separator: a scoped npm namespace ("pkg:npm/@scope/name")
// carries one earlier, and reading it as a version collapses every scoped
// package onto the single identity "pkg:npm/". A "#subpath" trails the version
// rather than being part of the name, so the search stops before it.
func purlVersionIndex(body string) int {
	name, _, _ := strings.Cut(body, "#")
	start := strings.LastIndexByte(name, '/') + 1
	if i := strings.IndexByte(name[start:], '@'); i > 0 {
		return start + i
	}
	return -1
}

// PURLVersion returns the version of a Package URL, or "" when it carries
// none. It is the exact complement of [VersionlessPURL]: together the two split
// one canonical PURL into the (purl_base, version) pair samples stores, so a
// lookup composed from them addresses the row the same PURL was ingested as.
// Like VersionlessPURL it also understands the non-spec "?qualifiers@version"
// ordering older composers emitted.
//
// The version comes back as its store writes it, "v2.12.0+incompatible", not as
// a PURL spells it ("%2B"): producers that name a version beside the PURL write
// it so, and the two must meet.
func PURLVersion(fullPURL string) string {
	body, quals, hasQuals := strings.Cut(fullPURL, "?")
	if i := purlVersionIndex(body); i > 0 {
		version, _, _ := strings.Cut(body[i+1:], "#")
		return DecodeVersion(version)
	}
	if hasQuals {
		if i := strings.LastIndexByte(quals, '@'); i > 0 && !strings.ContainsAny(quals[i+1:], "=&/") {
			return DecodeVersion(quals[i+1:])
		}
	}
	return ""
}

// DecodeVersion undoes a PURL's percent-encoding of a version. A version that
// is not validly encoded is returned as it is.
func DecodeVersion(version string) string {
	if decoded, ok := unescapePURL(version); ok {
		return decoded
	}
	return version
}

// PURLWithVersion returns the canonical PURL of one release: base, a package
// URL without a version, at version.
func PURLWithVersion(base, version string) string {
	if version == "" {
		return base
	}
	body, quals, hasQuals := strings.Cut(base, "?")
	body += "@" + escapePURL(version)
	if hasQuals {
		body += "?" + quals
	}
	return body
}

// cutQualifier removes the named qualifier from a PURL version/qualifier tail,
// returning its value and the tail without it (the "?" goes too when it was the
// only qualifier). found is false — and the tail returned unchanged — when the
// key isn't present.
func cutQualifier(tail, key string) (value, rest string, found bool) {
	ver, quals, hasQ := strings.Cut(tail, "?")
	if !hasQ {
		return "", tail, false
	}
	kept := make([]string, 0, 4)
	for q := range strings.SplitSeq(quals, "&") {
		if k, v, _ := strings.Cut(q, "="); !found && strings.EqualFold(k, key) {
			value, found = v, true
			continue
		}
		kept = append(kept, q)
	}
	if !found {
		return "", tail, false
	}
	if len(kept) == 0 {
		return value, ver, true
	}
	return value, ver + "?" + strings.Join(kept, "&"), true
}

// addQualifier merges one qualifier into a PURL version/qualifier tail
// ("@v", "?k=v", "@v?k=v", or ""), leaving an already-present key untouched. An
// empty qualifier is a no-op, so distro keys without one pass their tail through.
// canonicalQualifiers re-encodes a purl's qualifier VALUES to the spec's
// canonical percent-encoding, leaving keys and ordering alone.
//
// The spec's own test vectors encode reserved characters in qualifier values —
// "repository_url=repo.spring.io%2Frelease" — and fletch's purl::normalize does
// the same. Passing an input's spelling through instead meant
// "?repository_url=https://x" and "?repository_url=https:%2F%2Fx" were two keys
// for one package, and the two implementations disagreed on which was canonical.
//
// Decoding before re-encoding is what makes this idempotent: an already-encoded
// value decodes to the same bytes and comes back unchanged, so canonicalizing
// twice is canonicalizing once. A value with a malformed escape is left exactly
// as it arrived — it is not this function's job to guess at a broken purl, and
// rewriting it would invent a coordinate nobody published.
// openVSXQualifier distinguishes Open VSX from the Visual Studio Marketplace,
// which share the vscode-extension type. The value is written pre-encoded
// because that is the canonical spelling — see canonicalQualifiers.
const openVSXQualifier = "repository_url=https:%2F%2Fopen-vsx.org"

// cursorQualifier distinguishes Cursor's marketplace in the same way.
const cursorQualifier = "repository_url=https:%2F%2Fmarketplace.cursorapi.com"

// marketplaces is the qualifier each VS Code extension store's PURLs carry.
// The Visual Studio Marketplace is the type's default and carries none.
var marketplaces = map[string]string{"openvsx": openVSXQualifier, "cursor": cursorQualifier}

func canonicalQualifiers(tail string) string {
	ver, quals, ok := strings.Cut(tail, "?")
	if !ok || quals == "" {
		return tail
	}
	type qualifier struct{ key, text string }
	parts := make([]qualifier, 0, strings.Count(quals, "&")+1)
	for q := range strings.SplitSeq(quals, "&") {
		key, val, hasEq := strings.Cut(q, "=")
		if hasEq && val != "" {
			if decoded, ok := unescapePURL(val); ok {
				q = key + "=" + escapePURL(decoded)
			}
		}
		parts = append(parts, qualifier{key: asciiLower(key), text: q})
	}
	// The spec orders qualifiers by key, and fletch holds them in a BTreeMap,
	// so the same set written in two orders is one canonical string. Sorted by
	// the lowercased key because keys are case-insensitive; stable so a
	// repeated key keeps the order it arrived in rather than shuffling.
	slices.SortStableFunc(parts, func(a, b qualifier) int { return strings.Compare(a.key, b.key) })
	texts := make([]string, len(parts))
	for i, p := range parts {
		texts[i] = p.text
	}
	return ver + "?" + strings.Join(texts, "&")
}

func addQualifier(tail, qualifier string) string {
	if qualifier == "" {
		return tail
	}
	key, _, _ := strings.Cut(qualifier, "=")
	ver, quals, hasQ := strings.Cut(tail, "?")
	if !hasQ {
		return tail + "?" + qualifier
	}
	for q := range strings.SplitSeq(quals, "&") {
		if k, _, _ := strings.Cut(q, "="); strings.EqualFold(k, key) {
			return tail // already qualified; don't duplicate
		}
	}
	return ver + "?" + quals + "&" + qualifier
}

// splitExtensionID splits a VS Code / Open VSX coordinate into publisher and name,
// lowercased to canonical form. Marketplace ids use "publisher.name"; Open VSX
// exports "publisher/name". A bare id yields an empty publisher.
func splitExtensionID(name string) (publisher, ext string) {
	name = asciiLower(name)
	if pub, e, found := strings.Cut(name, "/"); found {
		return pub, e
	}
	if pub, e, found := strings.Cut(name, "."); found {
		return pub, e
	}
	return "", name
}

// asciiLower lowercases ASCII letters only, leaving every other byte
// untouched — the exact fold Rust's to_ascii_lowercase applies. Most PURL
// components fletch folds this way; the handful it instead folds with real
// Unicode casing (a distro package's name and vendor namespace) use
// [purlLower] below. A "%XX" percent-escape is
// copied through byte-for-byte: its hex digits encode a byte, not a letter,
// and this runs on the pre-escaping path — so on a second pass, once that
// path already carries a canonical (uppercase-hex) escape from the first,
// lowercasing "C" in "%C3" would make CanonicalizePURL diverge from its own
// output instead of being a fixed point.
func asciiLower(s string) string {
	if !strings.ContainsRune(s, '%') {
		lower := func(r rune) rune {
			if r >= 'A' && r <= 'Z' {
				return r + ('a' - 'A')
			}
			return r
		}
		return strings.Map(lower, s)
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '%' && i+2 < len(s) {
			if _, ok := unhex(s[i+1]); ok {
				if _, ok := unhex(s[i+2]); ok {
					b.WriteString(s[i : i+3])
					i += 2
					continue
				}
			}
		}
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b.WriteByte(c + ('a' - 'A'))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// purlLower is asciiLower's Unicode-aware counterpart. fletch's
// apply_type_rules folds a distro package's name and vendor namespace
// (deb/apk/alpm; rpm's namespace only, since its name is case-sensitive)
// with Rust's real str::to_lowercase(), not the ASCII-only fold every other
// component gets — so "Ünicode" there really does become "ünicode", not stay
// unchanged the way asciiLower would leave it. A "%XX" percent-escape is left
// alone for the same reason asciiLower leaves one alone.
func purlLower(s string) string {
	if !strings.ContainsRune(s, '%') {
		return strings.ToLower(s)
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if c := s[i]; c == '%' && i+2 < len(s) {
			if _, ok := unhex(s[i+1]); ok {
				if _, ok := unhex(s[i+2]); ok {
					b.WriteString(s[i : i+3])
					i += 3
					continue
				}
			}
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		b.WriteRune(unicode.ToLower(r))
		i += size
	}
	return b.String()
}

// pep503 normalizes a PyPI project name per PEP 503 — ASCII-lowercase, any run
// of '-'/'_'/'.' collapsed to a single '-' — the registry's own name
// equivalence. filefacts' manifest parser and fletch's purl::normalize apply
// the same fold, so a requirements.txt spelling and a download-derived
// spelling of one project always share a key. A "%XX" percent-escape is left
// alone for the same reason [asciiLower] leaves one alone: its hex digits are
// not letters, and mangling their case would break CanonicalizePURL's fixed
// point on its own already-escaped output.
func pep503(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	sep := false
	for i := 0; i < len(name); i++ {
		if c := name[i]; c == '%' && i+2 < len(name) {
			if _, ok := unhex(name[i+1]); ok {
				if _, ok := unhex(name[i+2]); ok {
					b.WriteString(name[i : i+3])
					i += 2
					sep = false
					continue
				}
			}
		}
		c := name[i]
		if c == '-' || c == '_' || c == '.' {
			if !sep {
				b.WriteByte('-')
				sep = true
			}
			continue
		}
		sep = false
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// lastSegment returns the final "/"-separated segment (fletch drops any vendor
// path for the app-store and distro types).
func lastSegment(name string) string {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		return name[i+1:]
	}
	return name
}

// buildGitPURL names a repository on a host other than github.com: the host,
// then the path the forge gives it, at least an owner and a repository
// (pkg:git/gitlab.com/group/subgroup/project). The host is lowercased, as DNS
// is; the path keeps its case, because forges disagree on whether it matters (a
// sourcehut ~user does).
func buildGitPURL(name, version string) (string, bool) {
	segments := strings.Split(name, "/")
	if len(segments) < 3 || !strings.Contains(segments[0], ".") {
		return "", false
	}
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	last := len(segments) - 1
	namespace := asciiLower(segments[0]) + "/" + strings.Join(segments[1:last], "/")
	return renderPURL("git", namespace, segments[last], version, ""), true
}

// renderPURL assembles a canonical PURL string, percent-encoding each path
// segment per RFC 3986 (the PURL spec's encoding rules) while keeping "/" as the
// namespace-segment separator. qualifier, if non-empty, is appended verbatim as
// the "?key=value" component (already-canonical form, e.g. Open VSX's
// repository_url).
func renderPURL(typ, namespace, name, version, qualifier string) string {
	var b strings.Builder
	b.WriteString("pkg:")
	b.WriteString(typ)
	b.WriteByte('/')
	if namespace != "" {
		for i, seg := range strings.Split(namespace, "/") {
			if i > 0 {
				b.WriteByte('/')
			}
			b.WriteString(escapePURL(seg))
		}
		b.WriteByte('/')
	}
	b.WriteString(escapePURL(name))
	if version != "" {
		b.WriteByte('@')
		b.WriteString(escapePURL(version))
	}
	if qualifier != "" {
		b.WriteByte('?')
		b.WriteString(qualifier)
	}
	return b.String()
}

const purlUpperhex = "0123456789ABCDEF"

// escapePURL percent-encodes a single PURL segment, leaving only the RFC 3986
// unreserved characters (A-Z a-z 0-9 - . _ ~) untouched. This encodes npm's "@"
// to "%40" and any other reserved byte automatically.
func escapePURL(s string) string {
	if !purlNeedsEscape(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := range len(s) {
		if c := s[i]; purlUnreserved(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(purlUpperhex[c>>4])
			b.WriteByte(purlUpperhex[c&0x0f])
		}
	}
	return b.String()
}

func purlNeedsEscape(s string) bool {
	for i := range len(s) {
		if !purlUnreserved(s[i]) {
			return true
		}
	}
	return false
}

func purlUnreserved(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	case c == '-', c == '.', c == '_', c == '~':
		return true
	case c == ':':
		// The spec's canonical test vectors keep ':' literal (an rpm/deb/alpm
		// epoch: "attr@1:2.4.47-2%2Bb1", "containers-common@1:0.47.4-4") —
		// only '+' and the truly reserved bytes are percent-encoded.
		return true
	default:
		return false
	}
}
