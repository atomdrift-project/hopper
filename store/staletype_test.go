package store

import (
	"maps"
	"testing"
	"time"
)

// TestQueueStaleType locks the stale-type backfill's selection: labeled files
// of the type, on disk, scanned before the cutoff are queued as an operator's
// rescan, the limit spends itself on the newest, and a re-run queues nothing
// twice.
func TestQueueStaleType(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	jpeg := func(bytes, label string, scanned time.Duration) *fixture {
		return with(base(bytes, label), func(f *fixture) { f.fileType, f.scanned = "jpeg", scanned })
	}
	// Stored in this order, so ids rise down the list: "newest" is last.
	world(ctx, t, st,
		jpeg("oldest", "good", 48*hour),
		jpeg("middle", "bad", 48*hour),
		jpeg("rescanned", "good", hour), // scanned since the cutoff
		jpeg("unlabeled", "unknown", 48*hour),
		with(jpeg("png", "good", 48*hour), func(f *fixture) { f.fileType = "png" }),
		with(jpeg("off disk", "good", 48*hour), func(f *fixture) { f.created = -1 }), // world gives it no path
		with(jpeg("unscanned", "good", 0), func(f *fixture) { f.atomscan = "" }),     // no scans row, as a member
		jpeg("already queued", "good", 48*hour),
		jpeg("newest", "good", 48*hour),
	)
	enqueue(ctx, t, st, QueueNew, digestOf("already queued"))

	cutoff := time.Now().Add(-30 * hour)
	matched, err := st.QueueStaleType(ctx, "jpeg", cutoff, "", 0, true)
	if err != nil || matched != 3 {
		t.Fatalf("dry run matched %d, %v; want oldest, middle and newest", matched, err)
	}
	if n, err := st.QueueStaleType(ctx, "jpeg", cutoff, "bad", 0, true); err != nil || n != 1 {
		t.Fatalf("dry run for bad matched %d, %v; want middle", n, err)
	}

	n, err := st.QueueStaleType(ctx, "jpeg", cutoff, "", 2, false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Priority{
		hexOf(digestOf("already queued")): QueueNew,
		hexOf(digestOf("newest")):         QueueRequested,
		hexOf(digestOf("middle")):         QueueRequested,
	}
	if got := priorities(ctx, t, st); n != 2 || !maps.Equal(got, want) {
		t.Fatalf("queued %d: %v, want the two newest at QueueRequested: %v", n, got, want)
	}
	if n, err = st.QueueStaleType(ctx, "jpeg", cutoff, "", 10, false); err != nil || n != 1 {
		t.Fatalf("second run queued %d, %v; want only oldest", n, err)
	}
	if n, err = st.QueueStaleType(ctx, "jpeg", cutoff, "", 10, false); err != nil || n != 0 {
		t.Errorf("rerun queued %d, %v; want 0", n, err)
	}
}

// Missing or malformed arguments are refused rather than widened.
func TestQueueStaleTypeRefusesBadArguments(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	cutoff := time.Now().Add(-30 * hour)
	for name, call := range map[string]func() (int64, error){
		"no type":   func() (int64, error) { return st.QueueStaleType(ctx, "", cutoff, "", 10, false) },
		"no cutoff": func() (int64, error) { return st.QueueStaleType(ctx, "jpeg", time.Time{}, "", 10, false) },
		"label":     func() (int64, error) { return st.QueueStaleType(ctx, "jpeg", cutoff, "unknown", 10, false) },
		"limit":     func() (int64, error) { return st.QueueStaleType(ctx, "jpeg", cutoff, "", 0, false) },
	} {
		if n, err := call(); err == nil || n != 0 {
			t.Errorf("%s: queued %d, err %v; want a refusal", name, n, err)
		}
	}
}

// A queue still in the 0-to-6 numbering is refused, as for go modules.
func TestQueueStaleTypeRefusesUnspacedQueue(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	world(ctx, t, st,
		with(base("photo", "good"), func(f *fixture) { f.fileType, f.scanned = "jpeg", 48*hour }),
		base("first scan", "unknown"),
	)
	enqueue(ctx, t, st, Priority(4), digestOf("first scan")) // the old QueueNew
	cutoff := time.Now().Add(-30 * hour)
	if n, err := st.QueueStaleType(ctx, "jpeg", cutoff, "", 10, false); err == nil || n != 0 {
		t.Fatalf("queued %d, err %v; want a refusal", n, err)
	}
	if err := st.respace(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := st.QueueStaleType(ctx, "jpeg", cutoff, "", 10, false); err != nil || n != 1 {
		t.Fatalf("after respace queued %d, %v; want 1", n, err)
	}
}
