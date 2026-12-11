package hopper

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

// A record dates its rules by when they were written, the same on every feed,
// so the answer carries that time and no feed beside it.
func TestRecordOfStoreDatesItsRules(t *testing.T) {
	written := time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		rec  store.Record
		want any
	}{
		{"oss", store.Record{RulesetAt: written, Feed: "oss"}, "2026-11-23T08:00:00Z"},
		{"zero-day", store.Record{RulesetAt: written, Feed: "zero-day"}, "2026-11-23T08:00:00Z"},
		{"undated", store.Record{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.rec.SHA256 = make([]byte, 32)
			body, err := json.Marshal(RecordOfStore(&tc.rec))
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]any
			if err := json.Unmarshal(body, &wire); err != nil {
				t.Fatal(err)
			}
			if wire["traits_at"] != tc.want {
				t.Errorf("traits_at = %v, want %v", wire["traits_at"], tc.want)
			}
			if _, ok := wire["feed"]; ok {
				t.Errorf("the answer names its feed: %s", body)
			}
		})
	}
}

// A record says when hopper first received its bytes, so a client can keep an
// answer about a sample as long as the corpus has known it; a record with no
// such time says nothing rather than the zero time.
func TestRecordOfStoreSaysWhenItWasIngested(t *testing.T) {
	first := time.Date(2026, 12, 1, 9, 30, 0, 0, time.FixedZone("EST", -5*3600))
	for _, tc := range []struct {
		name string
		rec  store.Record
		want any
	}{
		{"ingested", store.Record{IngestedAt: first}, "2026-12-01T14:30:00Z"},
		{"never", store.Record{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.rec.SHA256 = make([]byte, 32)
			body, err := json.Marshal(RecordOfStore(&tc.rec))
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]any
			if err := json.Unmarshal(body, &wire); err != nil {
				t.Fatal(err)
			}
			if wire["ingested_at"] != tc.want {
				t.Errorf("ingested_at = %v, want %v", wire["ingested_at"], tc.want)
			}
		})
	}
}
