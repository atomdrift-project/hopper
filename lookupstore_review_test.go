package hopper

import (
	"slices"
	"testing"

	"github.com/atomdrift-project/hopper/store"
)

func TestApplyReview(t *testing.T) {
	for _, tc := range []struct {
		label, source string
		want          *int // nil: fires_at left as measured
		reviewed      bool
	}{
		{ReviewGood, "triage", new(-1), true},
		{ReviewBad, "triage/batch-1", new(0), true},
		{ReviewDualUse, "triage", nil, true},
		{"inconclusive", "triage", nil, false},
		{ReviewGood, "harvest", nil, false},
		{ReviewGood, "triage/pool-review-20261029/best_guess", nil, false},
		{ReviewBad, "poppy:top10000:npm:rank4404:clean", nil, false},
		{ReviewBad, "cyclotron:unconvicted-hostile", new(0), true},
		{ReviewGood, "promoter", new(-1), true},
		{ReviewBad, "forager", nil, false},
	} {
		t.Run(tc.label+" from "+tc.source, func(t *testing.T) {
			measured := "Typosquatted malicious package"
			out := &LookupRecord{FiresAt: new(25), OwnFiresAt: new(25), Reason: &measured}
			applyReview(out, tc.label, tc.source)
			want := 25
			if tc.want != nil {
				want = *tc.want
			}
			if out.FiresAt == nil || *out.FiresAt != want {
				t.Errorf("fires_at %v, want %d", out.FiresAt, want)
			}
			if *out.OwnFiresAt != 25 {
				t.Errorf("own_fires_at %d, want the measured 25", *out.OwnFiresAt)
			}
			if *out.Reason != measured {
				t.Errorf("reason %q, want the analysis's %q", *out.Reason, measured)
			}
			switch {
			case tc.reviewed && (out.Reviewed == nil || out.Reviewed.Label != tc.label || out.Reviewed.Source != tc.source):
				t.Errorf("reviewed %+v, want %s from %s", out.Reviewed, tc.label, tc.source)
			case !tc.reviewed && out.Reviewed != nil:
				t.Errorf("reviewed %+v, want none", out.Reviewed)
			}
		})
	}
}

// A stored finding's description reaches the lookup, so a reader without the
// rules can say what the id means; one stored without it is named by id.
func TestRecordOfStoreRelaysAFindingsDescription(t *testing.T) {
	level := 0
	out := RecordOfStore(&store.Record{
		SHA256: make([]byte, 32), FiresAt: &level, Analyzed: true,
		Findings: []store.Finding{
			{ID: "objectives/c2/shell::reverse", Crit: 5, Desc: "Builds a reverse shell"},
			{ID: "objectives/exfil/creds::post", Crit: 4},
		},
	})
	want := []LookupFinding{
		{ID: "objectives/c2/shell::reverse", Crit: 5, Desc: "Builds a reverse shell"},
		{ID: "objectives/exfil/creds::post", Crit: 4},
	}
	if !slices.Equal(out.Findings, want) {
		t.Errorf("findings %+v, want %+v", out.Findings, want)
	}
}

// A reviewer's description is the reason a lookup serves: callers have only
// ever read a description from reason. Without one, the analysis's stands.
func TestRecordOfStoreServesTheDescriptionAsReason(t *testing.T) {
	for _, tc := range []struct{ label, identity, description, reason, want string }{
		{"bad", "", "dropper fetching a second stage", "legitimate vendor file", "dropper fetching a second stage"},
		{"bad", "vendor.dll", "dropper fetching a second stage", "legitimate vendor file", "vendor.dll: dropper fetching a second stage"},
		{"good", "RegScale compliance CLI", "shell commands come only from its own config", "Runs shell commands.", "RegScale compliance CLI"},
		{"bad", "", "", "legitimate vendor file", "legitimate vendor file"},
		{"bad", "", "dropper", "", "dropper"},
	} {
		out := RecordOfStore(&store.Record{
			SHA256: make([]byte, 32), Label: tc.label, Reason: tc.reason, Identity: tc.identity, Description: tc.description,
		})
		if out.Reason == nil || *out.Reason != tc.want {
			t.Errorf("description %q, reason %q: served %v, want %q", tc.description, tc.reason, out.Reason, tc.want)
		}
	}
	if out := RecordOfStore(&store.Record{SHA256: make([]byte, 32)}); out.Reason != nil {
		t.Errorf("no reason at all: served %q, want null", *out.Reason)
	}
}
