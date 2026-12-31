package store

import (
	"bytes"
	"encoding/hex"
	"io"
	"sort"
	"strings"
	"testing"
)

func TestCountHashesAcrossSources(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	sample, overlap, sighted, reference := sum("sample"), sum("overlap"), sum("sighted"), sum("reference")
	if _, err := st.pool.Exec(ctx, `INSERT INTO samples (sha256) VALUES (decode($1, 'hex')), (decode($2, 'hex'))`, sample, overlap); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddSightings(ctx, []Sighting{
		{Source: "one", Subject: overlap, Claim: "suspicious"},
		{Source: "two", Subject: sighted, Claim: "malicious"},
		{Source: "three", Subject: sighted, Claim: "malicious"},
		{Source: "one", Subject: "pkg:npm/omitted", Claim: "malicious"},
	}); err != nil {
		t.Fatal(err)
	}
	export := func(hashes ...string) io.Reader {
		t.Helper()
		sort.Strings(hashes)
		raw, err := hex.DecodeString(strings.Join(hashes, ""))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.NewReader(raw)
	}
	count, err := st.CountHashes(ctx, []io.Reader{export(overlap, reference), export(reference)})
	if err != nil || count.Total != 4 || count.AsOf <= 0 {
		t.Fatalf("coverage = %+v, %v, want 4 distinct hashes", count, err)
	}
	if _, err := st.CountHashes(ctx, []io.Reader{strings.NewReader("partial digest")}); err == nil {
		t.Fatal("count accepted an incomplete export")
	}
}
