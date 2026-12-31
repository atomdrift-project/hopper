package main

import (
	"regexp"
	"strings"

	"github.com/atomdrift-project/hopper/pkgparse"
)

// Forager writes the registry name as a directory and repeats it, with
// slashes flattened, in the tarball name. A walk can see the tarball
// before its sidecar. Recover only the coordinate, never capture metadata.
var npmReleasePath = regexp.MustCompile(`(?:^|/)(?:incoming|pending)/forager/javascript/npmjs[.]org/_/` +
	`((?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*)/([^/]+)[.]tgz$`)
var npmReleaseVersion = regexp.MustCompile(`^[0-9]+[.][0-9]+[.][0-9]+(?:-[0-9A-Za-z.-]+)?(?:[+][0-9A-Za-z.-]+)?$`)

func foragerNPMIdentity(path, version string) string {
	m := npmReleasePath.FindStringSubmatch(path)
	if m == nil || !npmReleaseVersion.MatchString(version) || m[2] != strings.ReplaceAll(m[1], "/", "-")+"-"+version {
		return ""
	}
	base, _ := pkgparse.SourcePURLIdentity("npm", "npmjs.org", m[1])
	return base
}
