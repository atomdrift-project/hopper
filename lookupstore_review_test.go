package hopper

import (
	"context"
	"slices"
	"strings"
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

// The legacy tables answer with the review as the verdict store does: one
// artifact reads the same whichever path serves it.
func TestLookupRecordAppliesAReview(t *testing.T) {
	ctx := context.Background()
	db := mustTestDB(t, ctx)

	for _, tc := range []struct {
		sha, label, source string
		want               int
		reviewed           bool
	}{
		{strings.Repeat("1", 64), ReviewGood, "triage", -1, true},
		{strings.Repeat("2", 64), ReviewDualUse, "triage/batch-1", 3, true},
		{strings.Repeat("3", 64), ReviewGood, "harvest", 3, false},
	} {
		if err := db.InsertSample(ctx, &Sample{
			SHA256: tc.sha, Path: "incoming/" + tc.sha + ".tgz", Source: "forager",
			Label: tc.label, LabelSource: tc.source,
		}); err != nil {
			t.Fatalf("InsertSample: %v", err)
		}
		if err := db.UpdateLitmusResult(ctx, tc.sha, []byte(`{"v":"7","lvl":3,"eng":"2.8.0"}`)); err != nil {
			t.Fatalf("UpdateLitmusResult: %v", err)
		}
		rec, err := db.LookupRecord(ctx, tc.sha, "", "")
		if err != nil {
			t.Fatalf("LookupRecord: %v", err)
		}
		if rec.FiresAt == nil || *rec.FiresAt != tc.want {
			t.Errorf("%s from %s: fires_at %v, want %d", tc.label, tc.source, rec.FiresAt, tc.want)
		}
		if got := rec.Reviewed != nil && rec.Reviewed.Label == tc.label; got != tc.reviewed {
			t.Errorf("%s from %s: reviewed %+v", tc.label, tc.source, rec.Reviewed)
		}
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
