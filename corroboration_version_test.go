package hopper

import (
	"path/filepath"
	"testing"

	"github.com/atomdrift-project/hopper/pkgparse"
)

// TestLocationFilenameYieldsVersion covers the recovery backfill-version relies
// on. The npm firehose stored these rows with an empty samples.version, which is
// what let a version-narrowed advisory look like a mismatch instead of a match;
// the filename the registry served is the authority we recover it from.
func TestLocationFilenameYieldsVersion(t *testing.T) {
	for _, tc := range []struct{ path, want string }{
		{"incoming/forager/javascript/npmjs.org/_/@whalent/agent-core/@whalent-agent-core-0.3.410.tgz", "0.3.410"},
		{"incoming/forager/javascript/npmjs.org/_/lodash/lodash-4.17.21.tgz", "4.17.21"},
		{"incoming/forager/python/pypi.org/_/requests/requests-2.31.0.tar.gz", "2.31.0"},
	} {
		if _, got, _ := pkgparse.ParseFilename(filepath.Base(tc.path)); got != tc.want {
			t.Errorf("ParseFilename(%q) version = %q, want %q", filepath.Base(tc.path), got, tc.want)
		}
	}
}
