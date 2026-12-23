package hopper

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestSightingFamily(t *testing.T) {
	tests := []struct{ source, want string }{
		{"ghsa", "github-advisories"},
		{"supplychain", "github-advisories"},
		{"osv", "ossf-malpkgs"},
		{"ossf", "ossf-malpkgs"},
		{"socket", "socket"}, // its own family
		{"aikido", "aikido"}, // kept separate from ossf despite overlap
		{"clamav", "clamav"}, // promoter's own detection is independent evidence
		{"cyclotron:https://example.com/feed", "cyclotron:https://example.com/feed"},
	}
	for _, tt := range tests {
		if got := SightingFamily(tt.source); got != tt.want {
			t.Errorf("SightingFamily(%q) = %q, want %q", tt.source, got, tt.want)
		}
	}
	// The 2-independent-family rule collapses same-upstream pairs to one vote.
	if SightingFamily("ghsa") != SightingFamily("supplychain") {
		t.Error("ghsa and supplychain must share a family")
	}
	if SightingFamily("ghsa") == SightingFamily("socket") {
		t.Error("ghsa and socket must be independent families")
	}
}

// subjects is each prepared sighting's (source, subject, affected).
func subjects(prepared []Sighting) [][3]string {
	out := make([][3]string, len(prepared))
	for i := range prepared {
		out[i] = [3]string{prepared[i].Source, prepared[i].Subject, prepared[i].Affected}
	}
	return out
}

func TestPrepareSightingsNormalizesSubjects(t *testing.T) {
	upperSHA := strings.ToUpper(strings.Repeat("ab", 32))
	got, err := PrepareSightings([]Sighting{
		{Source: "blog", Subject: upperSHA},
		{Source: "socket", Subject: "PKG:NPM/evil-pkg@1.2.3"}, // case + version drift
		{Source: "osm", Subject: "pkg:github/ZLedgerIaC/IaC"}, // a repository is case-insensitive
	}, "test")
	if err != nil {
		t.Fatalf("PrepareSightings: %v", err)
	}
	want := [][3]string{
		{"blog", strings.ToLower(upperSHA), ""},
		{"socket", "pkg:npm/evil-pkg", "1.2.3"},
		{"osm", "pkg:github/zledgeriac/iac", ""},
	}
	if !slices.Equal(subjects(got), want) {
		t.Errorf("prepared = %q, want %q", subjects(got), want)
	}
}

func TestPrepareSightingsDedupesBatch(t *testing.T) {
	got, err := PrepareSightings([]Sighting{
		{Source: "aikido", Subject: "pkg:npm/evil-pkg", URL: "https://a/1"},
		{Source: "aikido", Subject: "pkg:npm/evil-pkg", URL: "https://a/2"}, // same pair, other version's row
		{Source: "aikido", Subject: "pkg:npm/evil-pkg@2.0"},                 // same subject, exact 2.0 scope
		{Source: "socket", Subject: "pkg:npm/evil-pkg"},                     // distinct source survives
	}, "test")
	if err != nil {
		t.Fatalf("PrepareSightings: %v", err)
	}
	want := [][3]string{
		{"aikido", "pkg:npm/evil-pkg", ""},
		{"aikido", "pkg:npm/evil-pkg", "2.0"},
		{"socket", "pkg:npm/evil-pkg", ""},
	}
	if !slices.Equal(subjects(got), want) {
		t.Errorf("prepared = %q, want %q (two scopes for aikido, one socket)", subjects(got), want)
	}
	if got[0].URL != "https://a/1" {
		t.Errorf("first occurrence did not win: URL = %q", got[0].URL)
	}
}

// A document that cannot be kept is dropped and its claim kept.
func TestPrepareSnapshot(t *testing.T) {
	removal := Sighting{Source: "vsmarketplace", Subject: "pkg:vscode-extension/orangex4/hsnips"}
	other := Sighting{Source: "vsmarketplace", Subject: "pkg:vscode-extension/inu1255/easy-sftp"}
	got, err := prepareSnapshot([]Sighting{removal, other, removal})
	if err != nil || len(got) != 2 {
		t.Errorf("prepareSnapshot with a repeat = %d rows, %v; want 2 rows", len(got), err)
	}
	if _, err := prepareSnapshot([]Sighting{removal, {Source: "vsmarketplace", Subject: "hsnips"}}); err == nil {
		t.Error("prepareSnapshot accepted a row it cannot record")
	}
}

func TestPrepareSightingsDropsBadRecords(t *testing.T) {
	good := &SightingRecord{Format: "osv.v1", Raw: json.RawMessage(`{"id":"MAL-1"}`)}
	huge := json.RawMessage(`"` + strings.Repeat("x", MaxSightingRecordBytes) + `"`)
	got, err := PrepareSightings([]Sighting{
		{Source: "osv", Subject: "pkg:npm/a", Record: good},
		{Source: "osv", Subject: "pkg:npm/b", Record: &SightingRecord{Format: "osv.v1", Raw: json.RawMessage(`not json`)}},
		{Source: "osv", Subject: "pkg:npm/c", Record: &SightingRecord{Raw: json.RawMessage(`{}`)}},
		{Source: "osv", Subject: "pkg:npm/d", Record: &SightingRecord{Format: "osv.v1", Raw: huge}},
	}, "test")
	if err != nil || len(got) != 4 {
		t.Fatalf("prepared %d (%v), want every claim", len(got), err)
	}
	if got[0].Record != good {
		t.Error("a good document was dropped")
	}
	for _, g := range got[1:] {
		if g.Record != nil {
			t.Errorf("%s kept a document it should not: %s", g.Subject, g.Record.Raw[:min(20, len(g.Record.Raw))])
		}
	}
}

func TestPrepareSightingsSkipsInvalid(t *testing.T) {
	got, err := PrepareSightings([]Sighting{
		{Source: "", Subject: "pkg:npm/x"},               // no source
		{Source: "aikido", Subject: ""},                  // no subject
		{Source: "aikido", Subject: "not-a-sha-or-purl"}, // neither sha nor purl
	}, "test")
	if err != nil {
		t.Fatalf("PrepareSightings: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("prepared = %+v, want none (all invalid)", got)
	}
}
