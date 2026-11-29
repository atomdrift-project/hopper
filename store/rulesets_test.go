package store

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper/scanresult"
)

// A ruleset's commit time and feed come from the first upload that names
// them, and stand. What hopper cannot read is ignored rather than refused:
// the result is still stored, and the record says nothing of how new its
// rules are.
func TestRulesets(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	sum := sha256.Sum256([]byte("package bytes"))
	hour := 14
	// write stores the archive fixture scanned an hour later than the last,
	// under ruleset and with stamp fields extra after it.
	write := func(t *testing.T, ruleset, extra string) *Record {
		t.Helper()
		hour++
		r := archive()
		r.header = strings.NewReplacer(
			`"ruleset":"r1"`, `"ruleset":"`+ruleset+`"`+extra,
			"T15:00:00Z", fmt.Sprintf("T%02d:00:00Z", hour),
		).Replace(r.header)
		files, err := scanresult.Decode(r.body(t).Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Write(ctx, files); err != nil {
			t.Fatal(err)
		}
		rec, err := st.BySHA256(ctx, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		if rec.Ruleset != ruleset {
			t.Fatalf("ruleset %q, want %q", rec.Ruleset, ruleset)
		}
		return rec
	}
	committed := time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)
	const full = "d16ff354d6f1b0e4c5a2f8e7d9c3b1a0f6e5d4c3"
	at := `,"ruleset_at":"2026-11-23T08:00:00Z"`

	rec := write(t, full, at+`,"feed":"supporter"`)
	if !rec.RulesetAt.Equal(committed) || rec.Feed != "supporter" {
		t.Errorf("first upload: %v %q", rec.RulesetAt, rec.Feed)
	}
	later := `,"ruleset_at":"2026-11-24T08:00:00Z","feed":"zero-day"`
	if rec = write(t, full, later); rec.Feed != "supporter" || !rec.RulesetAt.Equal(committed) {
		t.Errorf("a later upload changed the record: %v %q", rec.RulesetAt, rec.Feed)
	}

	for name, extra := range map[string]string{
		"no time":         `,"feed":"zero-day"`,
		"no feed":         at,
		"unreadable time": `,"ruleset_at":"yesterday","feed":"zero-day"`,
		"unknown feed":    at + `,"feed":"nightly"`,
		"neither":         ``,
	} {
		t.Run(name, func(t *testing.T) {
			rec := write(t, "other-"+strings.ReplaceAll(name, " ", "-"), extra)
			if !rec.RulesetAt.IsZero() || rec.Feed != "" {
				t.Errorf("recorded %v %q", rec.RulesetAt, rec.Feed)
			}
		})
	}
}
