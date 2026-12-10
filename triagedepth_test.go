package hopper

import (
	"strings"
	"testing"
)

// A sighting whose subject is a digest dressed as a package must be stored as
// the digest, both on the way in and when the canonicaliser sweeps what is
// already there. This is the ledger side of forager's sightingSubject bug: the
// producer minted pkg:<eco>/<64 hex> and nothing here refused it, so 1,050 rows
// named nothing at all — 901 of them samples we hold, 767 convicted malware
// reading as uncorroborated to the acquit queue.
func TestSightingDigestWearingAPURLIsFoldedBack(t *testing.T) {
	const sha = "00027cd3ed57fe8dce74c50beb4179e430ce731cfccd6ec61d98d8e92806e219"
	for _, subject := range []string{
		"pkg:npm/" + sha,
		"pkg:pypi/" + sha,
		"pkg:npm/" + sha + "@1.0.0",
		"pkg:npm/" + strings.ToUpper(sha),
	} {
		if got := normalizeSubject(subject); got != sha {
			t.Errorf("normalizeSubject(%.28s…) = %q, want the bare digest", subject, got)
		}
	}
	// A real package is untouched, including one whose name is short hex.
	for subject, want := range map[string]string{
		"pkg:npm/left-pad":   "pkg:npm/left-pad",
		"pkg:npm/deadbeef":   "pkg:npm/deadbeef",
		"pkg:npm/lodash@1.2": "pkg:npm/lodash",
	} {
		if got := normalizeSubject(subject); got != want {
			t.Errorf("normalizeSubject(%q) = %q, want %q", subject, got, want)
		}
	}
}
