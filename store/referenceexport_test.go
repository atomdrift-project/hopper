package store

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

func TestExportReferenceGoodExcludesCorpusAndExactSightings(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	sample, sighted, good := sum("local record"), sum("exact sighting"), sum("unobserved NSRL match")
	if _, err := st.pool.Exec(ctx, `WITH local AS (
		INSERT INTO samples (sha256) VALUES (decode($1, 'hex')) RETURNING id
	) INSERT INTO scans (sample_id, scanned_at, ruleset) SELECT id, now(), 'test' FROM local`, sample); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddSightings(ctx, []Sighting{{Source: "feed", Subject: sighted, Claim: "suspicious"}}); err != nil {
		t.Fatal(err)
	}
	keys := []string{sample, sighted, good}
	slices.Sort(keys)
	input, err := hex.DecodeString(strings.Join(keys, ""))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	n, asOf, err := st.ExportReferenceGood(ctx, bytes.NewReader(input), &out)
	if err != nil || asOf.IsZero() || n != 1 || hex.EncodeToString(out.Bytes()) != good {
		t.Fatalf("export = %x, count=%d, as-of=%v, err=%v", out.Bytes(), n, asOf, err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE scans SET scanned_at = now() - interval '3 days'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ExportReferenceGood(ctx, bytes.NewReader(input), &out); err == nil {
		t.Fatal("stale corpus was accepted")
	}
}
