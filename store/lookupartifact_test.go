package store

import (
	"strings"
	"testing"
	"time"
)

func TestLookupTracksSuccessfulConfirmations(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	digest := digestOf("package bytes")
	report := archive()
	report.write(ctx, t, st)

	// The same successful report touches only scans, so the analysis time
	// must advance even though the verdict's formed_at stays the same.
	report.header = strings.Replace(report.header, "15:00:00", "16:00:00", 1)
	if stats := report.write(ctx, t, st); stats.Stamped != 1 || stats.Verdicts != 0 {
		t.Fatalf("confirmation unexpectedly replaced verdicts: %+v", stats)
	}
	stamp, err := st.ArtifactByDigest(ctx, digest)
	if err != nil {
		t.Fatal(err)
	}
	confirmed := time.Date(2026, 11, 12, 16, 0, 0, 0, time.UTC)
	if stamp.TraitsVersion != "r1" || stamp.AnalyzedAt == nil || !stamp.AnalyzedAt.Equal(confirmed) {
		t.Fatalf("wrong confirmation: %+v", stamp)
	}

	failed := &result{
		header: strings.Replace(report.header, "16:00:00", "17:00:00", 1),
		files:  report.files,
	}
	delete(failed.files[0], "report")
	delete(failed.files[0], "ml")
	delete(failed.files[0], "floor")
	delete(failed.files[1], "report")
	failed.files[0]["verdict"] = map[string]any{"outcome": "timeout"}
	failed.write(ctx, t, st)
	stamp, err = st.ArtifactByDigest(ctx, digest)
	if err != nil {
		t.Fatal(err)
	}
	if stamp.AnalyzedAt == nil || !stamp.AnalyzedAt.Equal(confirmed) {
		t.Fatalf("failed scan changed the successful confirmation: %+v", stamp)
	}
	record, err := st.BySHA256(ctx, digest)
	if err != nil || !record.ScannedAt.Equal(*stamp.AnalyzedAt) {
		t.Fatalf("verdict lookup disagrees with artifact lookup: %+v, %v", record, err)
	}
}
