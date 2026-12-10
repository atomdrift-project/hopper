package main

import (
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper"
)

// TestRescanCardShowsEveryTier locks the regression the Rescan card was
// rebuilt for. On 2026-09-13 it rendered "0 pending / stale traits disabled"
// on a host whose repair tier held 123,921 rows and was actively handing them
// out: the count was one tier alone. The card must report the tiers that do
// have work, and read "caught up" only on a queue that is empty.
func TestRescanCardShowsEveryTier(t *testing.T) {
	prod := hopper.RescanDepths{Forced: 17, Repair: 123921} // age tier empty
	if prod.Total() != 123938 {
		t.Fatalf("Total() = %d, want 123938", prod.Total())
	}
	meta := strings.Join(append(rescanTiers(prod), drainMeta(prod.Total(), queueFlow{})), " &middot; ")
	for _, want := range []string{"123,921", "repair", "17", "forced"} {
		if !strings.Contains(meta, want) {
			t.Errorf("meta %q missing %q", meta, want)
		}
	}
	if strings.Contains(meta, "caught up") {
		t.Errorf("a non-empty rescan queue must not read as caught up: %q", meta)
	}
	if got := drainMeta(0, queueFlow{}); !strings.Contains(got, "caught up") {
		t.Errorf("an empty queue should read caught up, got %q", got)
	}
}
