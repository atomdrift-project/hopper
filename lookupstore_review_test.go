package hopper

import "testing"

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
			if changed := *out.Reason != measured; changed != tc.reviewed {
				t.Errorf("reason %q, want it replaced only by a review", *out.Reason)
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
