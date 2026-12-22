package hopper

import (
	"testing"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

func TestPublicationBounds(t *testing.T) {
	d := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	hour := func(n int) time.Time {
		if n == 0 {
			return time.Time{}
		}
		return d.Add(time.Duration(n-10) * time.Hour)
	}
	for _, tc := range []struct {
		report, absent, observed int
		want, dispute            string
	}{
		{9, 11, 14, "first", "reported_before_verified_absence"},
		{8, 9, 14, "unknown", "reported_before_verified_absence"},
		{9, 8, 14, "beaten", ""},
		{9, 0, 14, "beaten", ""},
		{12, 8, 14, "first", ""},
		{16, 11, 14, "first", "reported_after_observation"},
		{0, 11, 14, "first", ""},
		{0, 8, 14, "unknown", ""},
		{0, 0, 9, "beaten", ""},
		{0, 0, 14, "unknown", ""},
		{10, 0, 14, "unknown", ""},
		{9, 11, 9, "unknown", "inconsistent_observations"},
	} {
		g := &store.SightingTiming{Revision: "v1", ReportedAt: hour(tc.report), LastAbsentAt: hour(tc.absent), ObservedAt: hour(tc.observed)}
		p := DiscoverySource{Revision: "v1", TrustPublicationDate: true, CompleteSnapshot: true}
		lo, hi, dispute := publicationBounds(g, p)
		got := "unknown"
		if !hi.IsZero() && hi.Before(d) {
			got = "beaten"
		} else if !lo.IsZero() && lo.After(d) {
			got = "first"
		}
		if got != tc.want || dispute != tc.dispute {
			t.Errorf("%+v got %s / %s", tc, got, dispute)
		}
	}
	// An imprecise date that overlaps the check is not contradicted.
	p := DiscoverySource{Revision: "v1", TrustPublicationDate: true, CompleteSnapshot: true, ClockSkewSeconds: 3}
	g := &store.SightingTiming{Revision: "v1", ReportedAt: hour(8), ReportedUntil: hour(14), LastAbsentAt: hour(9), ObservedAt: hour(15)}
	lo, hi, dispute := publicationBounds(g, p)
	if dispute != "" || !lo.Equal(hour(9).Add(-3*time.Second)) || !hi.Equal(hour(14).Add(3*time.Second)) {
		t.Fatalf("overlapping bounds got %v %v %q", lo, hi, dispute)
	}
	g.ReportedUntil, g.ChangedAt = time.Time{}, hour(13)
	lo, _, dispute = publicationBounds(g, p)
	if dispute != "reported_before_verified_absence" || !lo.Equal(hour(9).Add(-3*time.Second)) {
		t.Fatalf("edited report hid a contradiction: %v %q", lo, dispute)
	}
}

func TestDiscoveryNeedsCoverageAndAllAccusations(t *testing.T) {
	d := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	checked, now := d.Add(time.Hour), d.Add(2*time.Hour)
	s := store.DiscoverySample{
		SHA:  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Name: "pkg:npm/example", Version: "1", DetectedAt: &d, Eligible: true,
	}
	p := DiscoveryPolicy{"pilot": {Revision: "v1", Scopes: []string{"pkg:npm", "sha256"}, FreshForSeconds: 7200, CompleteSnapshot: true}}
	c := map[string]store.DiscoveryCoverage{"pilot": {Revision: "v1", CheckedAt: &checked, Healthy: true}}
	check := func(want string, claims ...store.Sighting) {
		t.Helper()
		got := p.assess(s, claims, c, now)
		if got.Status != want {
			t.Fatalf("want %s, got %+v", want, got)
		}
	}
	check("exclusive")
	valid := store.Sighting{Source: "pilot", Operator: "pilot", Subject: s.Name, Affected: "1", Discovery: &store.SightingTiming{
		Revision: "v1", ReportedAt: d.Add(-time.Hour), LastAbsentAt: checked, ObservedAt: now,
	}}
	check("first", valid)
	check("unknown", valid, store.Sighting{Source: "legacy", Subject: s.SHA})
	check("first", valid, store.Sighting{Source: "legacy", Subject: s.Name, Affected: "2"})
	valid.Affected = "<= 2"
	check("unknown", valid)
	valid.Affected = "1"
	valid.Operator = "relayed"
	check("unknown", valid)
	c["pilot"] = store.DiscoveryCoverage{Revision: "v1", CheckedAt: &checked}
	check("unknown")
	c["pilot"] = store.DiscoveryCoverage{Revision: "v1", CheckedAt: &checked, Healthy: true}
	now = checked.Add(2 * time.Hour)
	check("unknown")
}

// A claim's own date never outranks hopper having already held the claim: a
// source that re-dates an old claim must not turn a late detection into a first.
func TestFallbackDateCannotPostdateReceipt(t *testing.T) {
	d := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	checked, now := d.Add(time.Hour), d.Add(2*time.Hour)
	s := store.DiscoverySample{
		SHA:  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Name: "pkg:npm/example", Version: "1", DetectedAt: &d, Eligible: true,
	}
	p := DiscoveryPolicy{"pilot": {Revision: "v1", Scopes: []string{"pkg:npm"}, FreshForSeconds: 7200}}
	c := map[string]store.DiscoveryCoverage{"pilot": {Revision: "v1", CheckedAt: &checked, Healthy: true}}
	for _, tc := range []struct {
		name            string
		published, seen time.Time
		observed        time.Time
		want            string
	}{
		{name: "dated after detection", published: d.Add(time.Hour), seen: d.Add(90 * time.Minute), want: "first"},
		{name: "dated before detection", published: d.Add(-time.Hour), seen: d.Add(time.Hour), want: "beaten"},
		{name: "undated, received later", seen: d.Add(time.Hour), want: "first"},
		{name: "held before detection, re-dated after", published: d.Add(time.Hour), seen: d.Add(-time.Hour), want: "beaten"},
		{name: "held just after detection, dated much later", published: d.Add(24 * time.Hour), seen: d.Add(30 * time.Second), want: "unknown"},
		{name: "observed before its date", published: d.Add(24 * time.Hour), observed: d.Add(time.Hour), want: "unknown"},
	} {
		g := store.Sighting{
			Source: "pilot", Operator: "pilot", Subject: s.Name, Affected: "1",
			PublishedAt: tc.published, FirstSeen: tc.seen,
		}
		if !tc.observed.IsZero() {
			g.Discovery = &store.SightingTiming{Revision: "v1", ObservedAt: tc.observed}
		}
		if got := p.assess(s, []store.Sighting{g}, c, now); got.Status != tc.want {
			t.Errorf("%s: want %s, got %+v", tc.name, tc.want, got)
		}
	}
}
