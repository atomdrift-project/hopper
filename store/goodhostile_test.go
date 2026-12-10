package store

import (
	"testing"
	"time"
)

// A verdict from before scans measured a level is rescanned through its
// archive: the archive is queued, and its new line replaces the old verdict.
func TestQueueGoodWithHostile(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	member := sum("old verdict")
	scan := func(hour, verdict string) {
		t.Helper()
		var v map[string]any
		if verdict == "old" {
			v = map[string]any{"outcome": "ok", "class": "hostile", "top": []map[string]any{{"id": "a::b", "crit": 4}}}
		} else {
			v = map[string]any{"outcome": "ok", "class": "benign", "fires_at": -1}
		}
		r := &result{
			header: `{"v":8,"scan":{"engine":"3.0.0","ruleset":"r1","level":25,"worker":"w1","at":"2026-11-12T` + hour + `:00:00Z","ms":40},"files":2}`,
			files: []map[string]any{
				{
					"sha256": sum("library"), "size": 9000, "type": "zip",
					"verdict":  map[string]any{"outcome": "ok", "class": "benign", "fires_at": -1},
					"contents": map[string]any{"children": []int{1}, "paths": []string{"lib.js"}},
				},
				{"sha256": member, "size": 900, "type": "javascript", "verdict": v},
			},
		}
		r.write(ctx, t, st)
	}
	scan("10", "old")
	if _, err := st.pool.Exec(ctx, `UPDATE samples SET label = 'good' WHERE sha256 = $1`, digestOf("library")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO locations (sample_id, path) SELECT id, '/data/lib.zip' FROM samples
		WHERE sha256 = $1 AND NOT EXISTS (SELECT 1 FROM locations l WHERE l.sample_id = samples.id)`, digestOf("library")); err != nil {
		t.Fatal(err)
	}

	cutoff := time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC)
	for _, dry := range []bool{true, false} {
		if n, err := st.QueueGoodWithHostile(ctx, cutoff, 10, dry); err != nil || n != 1 {
			t.Fatalf("dry %v: %d, %v; want the archive", dry, n, err)
		}
	}
	scan("11", "new")
	rec, err := st.BySHA256(ctx, digestOf("old verdict"))
	if err != nil || rec.Class != "benign" {
		t.Fatalf("member %+v, %v; want the new verdict", rec, err)
	}
	if n, err := st.QueueGoodWithHostile(ctx, cutoff, 10, true); err != nil || n != 0 {
		t.Errorf("after the rescan: %d, %v; want nothing left", n, err)
	}
}
