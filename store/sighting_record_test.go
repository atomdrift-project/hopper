package store

import (
	"testing"
)

// A claim keeps the document it was made in; a writer that sends none leaves
// it as it was, and a changed document replaces it.
func TestSightingRecord(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	// holds reports whether the stored document is want, compared as JSON
	// (jsonb keeps its own key order).
	holds := func(want string) bool {
		t.Helper()
		var same bool
		if err := st.pool.QueryRow(ctx, `SELECT record IS NOT DISTINCT FROM nullif($1, '')::jsonb FROM sightings
			WHERE source = 'osv' AND subject = 'pkg:npm/evil' AND affected = ''`, want).Scan(&same); err != nil {
			t.Fatal(err)
		}
		return same
	}
	add := func(record string) int {
		t.Helper()
		n, err := st.AddSightings(ctx, []Sighting{{Source: "osv", Subject: "pkg:npm/evil", Claim: "malicious", Record: record}})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	const first = `{"format": "osv.v1", "raw": {"id": "MAL-2026-1"}}`
	if n := add(first); n != 1 || !holds(first) {
		t.Fatalf("added %d; the document is not the one sent", n)
	}
	if n := add(""); n != 0 || !holds(first) {
		t.Errorf("a writer without the document changed %d rows or erased it", n)
	}
	if n := add(first); n != 0 {
		t.Errorf("the same document again changed %d rows", n)
	}
	const revised = `{"format": "osv.v1", "raw": {"id": "MAL-2026-1", "withdrawn": "2026-12-21"}}`
	if n := add(revised); n != 1 || !holds(revised) {
		t.Errorf("a revised document changed %d rows or was not stored", n)
	}

	// The rows readers serve never carry it.
	got, err := st.Sightings(ctx, []string{"pkg:npm/evil"})
	if err != nil || len(got["pkg:npm/evil"]) != 1 || got["pkg:npm/evil"][0].Record != "" {
		t.Errorf("sightings = %+v (%v), want one row without its document", got, err)
	}
}
