package hopper

import (
	"testing"

	"github.com/atomdrift-project/hopper/pkgparse"
)

// Covers answers the narrow question: is this claim evidence about ONE release?
//
// The two samples in the name are the ones that prompted it. Both are ordinary
// releases of real packages that a much later compromise of the same package
// caused to be shown as externally flagged: MAL-2025-6020 names is 3.3.1 and
// 5.0.0, MAL-2026-3475 names @tanstack/router-devtools-core 1.167.6 and
// 1.167.9, and neither says anything about the releases below.
func TestCoversNarrowsToTheReleasesNamed(t *testing.T) {
	const pkg = "pkg:npm/is"
	for _, tc := range []struct {
		name     string
		subject  string
		affected string
		version  string
		want     bool
	}{
		{"named release", pkg, "3.3.1, 5.0.0", "3.3.1", true},
		{"unnamed older release", pkg, "3.3.1, 5.0.0", "0.1.2", false},
		{"unnamed newer release", pkg, "3.3.1, 5.0.0", "6.0.0", false},
		{"tanstack unnamed", "pkg:npm/%40tanstack/router-devtools-core", "1.167.9, 1.167.6", "1.162.6", false},

		// Unnarrowable scopes speak for the package: dropping them would lose
		// real citations, which is the opposite failure.
		{"every release", pkg, AllVersions, "0.1.2", true},
		{"scope unknown", pkg, "", "0.1.2", true},
		{"ghsa all releases", pkg, ">= 0", "0.1.2", true},
		{"range", pkg, "<2.0.0", "0.1.2", true},
		{"mixed range", pkg, ">=1.0.0, <2.0.0", "0.1.2", true},

		// A release is not obliged to start with a digit.
		{"v-prefixed, named", pkg, "v1.2.3", "v1.2.3", true},
		{"v-prefixed, unnamed", pkg, "v1.2.3", "v1.2.4", false},

		// "= 1.2.3" still names one immutable release.
		{"equality, named", pkg, "= 1.2.3", "1.2.3", true},
		{"equality, unnamed", pkg, "= 1.2.3", "1.2.4", false},

		// A digest names bytes, which have no releases at all.
		{"digest subject", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "3.3.1", "0.1.2", true},

		// Nothing to narrow with.
		{"caller holds no version", pkg, "3.3.1, 5.0.0", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Sighting{Subject: tc.subject, Affected: tc.affected}
			if got := s.Covers(tc.version); got != tc.want {
				t.Errorf("Covers(%q) with affected %q = %v, want %v",
					tc.version, tc.affected, got, tc.want)
			}
		})
	}
}

// Covers and coversEveryRelease answer different questions, and an empty scope
// is where they must disagree: Assess holds no version and must not convict on
// a field nobody filled, while a caller holding the release cannot rule it out.
func TestCoversAndCoversEveryReleaseDisagreeOnUnknownScope(t *testing.T) {
	s := &Sighting{Subject: "pkg:npm/is", Affected: ""}
	if coversEveryRelease(s) {
		t.Error("an unknown scope must not convict every release")
	}
	if !s.Covers("0.1.2") {
		t.Error("an unknown scope must still be shown against a release it cannot exclude")
	}
}

// A claim naming this exact release is evidence against it.
//
// The ledger keys package claims on the version-less purl_base, so without the
// release in hand "MAL-2025-6020 names is 3.3.1" and "this sample is is 3.3.1"
// are two facts that meet nowhere, and the claim can only be counted as Scoped.
// /v1/lookup held the version and dropped it, so the most precise evidence the
// ledger carries reached no consumer at all.
func TestAssessReleaseCountsAClaimNamingThisRelease(t *testing.T) {
	const purl = "pkg:npm/is"
	rows := []Sighting{{
		Source: "osv", Operator: "ossf-malpkgs", Subject: purl,
		Affected: "3.3.1, 5.0.0", Claim: ClaimMalicious, Basis: BasisReviewed,
	}}

	// The release the advisory names.
	named := AssessRelease(rows, "3.3.1")
	if named.Scoped != 0 || len(named.Operators) != 1 {
		t.Errorf("3.3.1 is named by the advisory: got scoped=%d operators=%v",
			named.Scoped, named.Operators)
	}
	if _, ok := Floor(named.Confidence); !ok {
		t.Errorf("a reviewed claim naming this release justifies a floor, got %v", named.Confidence)
	}

	// A release it does not name, and the version-less question, both unchanged.
	for _, tc := range []struct{ name, version string }{
		{"unnamed release", "0.1.2"},
		{"no release in hand", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := AssessRelease(rows, tc.version)
			if a.Scoped != 1 || len(a.Operators) != 0 {
				t.Errorf("got scoped=%d operators=%v, want the claim counted as scoped only",
					a.Scoped, a.Operators)
			}
			if _, ok := Floor(a.Confidence); ok {
				t.Error("a claim that does not name this release must justify no floor")
			}
		})
	}
}

// convicts must not inherit Covers's permissiveness. Covers keeps a claim whose
// scope is unreadable so a reader still sees it; believing the same row is what
// graded num2words 0.5.14 hostile while every source that named versions named
// 0.5.15 and 0.5.16.
func TestAssessReleaseRefusesScopesItCannotRead(t *testing.T) {
	for _, affected := range []string{"", "<2.0.0", ">=1.0.0, <2.0.0"} {
		t.Run("affected="+affected, func(t *testing.T) {
			rows := []Sighting{{
				Source: "osv", Operator: "ossf-malpkgs", Subject: "pkg:pypi/num2words",
				Affected: affected, Claim: ClaimMalicious, Basis: BasisReviewed,
			}}
			a := AssessRelease(rows, "0.5.14")
			if len(a.Operators) != 0 {
				t.Errorf("affected %q must not convict 0.5.14, got operators=%v", affected, a.Operators)
			}
			// ...while the display rule still shows it.
			if !rows[0].Covers("0.5.14") {
				t.Errorf("affected %q should still be shown to a reader", affected)
			}
		})
	}
}

func TestWithVersionKeepsQualifiers(t *testing.T) {
	for _, tc := range []struct{ base, version, want string }{
		{"pkg:npm/is", "3.3.1", "pkg:npm/is@3.3.1"},
		{"pkg:npm/%40scope/pkg", "1.0.0", "pkg:npm/%40scope/pkg@1.0.0"},
		{
			"pkg:golang/example.com/m?repository_url=proxy.example",
			"v1.2.3",
			"pkg:golang/example.com/m@v1.2.3?repository_url=proxy.example",
		},
	} {
		if got := pkgparse.PURLWithVersion(tc.base, tc.version); got != tc.want {
			t.Errorf("pkgparse.PURLWithVersion(%q, %q) = %q, want %q", tc.base, tc.version, got, tc.want)
		}
	}
}
