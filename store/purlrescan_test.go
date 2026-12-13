package store

import (
	"maps"
	"testing"
	"time"
)

// TestQueuePurl locks the package rescan's selection: files on disk whose
// name starts with the prefix, narrowed by class, label and cutoff, are
// queued as an operator's rescan, newest first; one queued lower is raised.
func TestQueuePurl(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	pkg := func(bytes, name, class string) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) { f.pkg, f.atomscan = name, class })
	}
	// Stored in this order, so ids rise down the list.
	world(ctx, t, st,
		pkg("benign", "pkg:pypi/litellm", "benign"),
		pkg("suspicious", "pkg:pypi/litellm", "suspicious"),
		with(pkg("bad", "pkg:pypi/litellm", "hostile"), func(f *fixture) { f.label = "bad" }),
		pkg("proxy", "pkg:pypi/litellm-proxy", "hostile"),
		pkg("other", "pkg:pypi/requests", "hostile"),
		pkg("npm", "pkg:npm/litellm", "hostile"),
		with(pkg("off disk", "pkg:pypi/litellm", "hostile"), func(f *fixture) { f.created = -1 }),
		with(pkg("old", "pkg:pypi/litellm", "hostile"), func(f *fixture) { f.scanned = 48 * hour }),
		pkg("stale queued", "pkg:pypi/litellm", "hostile"),
		pkg("upload queued", "pkg:pypi/litellm", "hostile"),
	)
	enqueue(ctx, t, st, QueueStale, digestOf("stale queued"))
	enqueue(ctx, t, st, QueueUpload, digestOf("upload queued"))

	for _, tc := range []struct {
		name string
		q    PurlRescan
		want int64
	}{
		{"any", PurlRescan{Prefix: "pkg:pypi/litellm"}, 7},
		{"hostile", PurlRescan{Prefix: "pkg:pypi/litellm", Class: "hostile"}, 5},
		{"flagged", PurlRescan{Prefix: "pkg:pypi/litellm", Class: "flagged"}, 6},
		{"suspicious", PurlRescan{Prefix: "pkg:pypi/litellm", Class: "suspicious"}, 1},
		{"bad", PurlRescan{Prefix: "pkg:pypi/litellm", Label: "bad"}, 1},
		{"before", PurlRescan{Prefix: "pkg:pypi/litellm", Before: time.Now().Add(-24 * hour)}, 1},
		{"exact-ish", PurlRescan{Prefix: "pkg:pypi/litellm-"}, 1},
	} {
		if n, err := st.QueuePurl(ctx, tc.q, true); err != nil || n != tc.want {
			t.Errorf("%s: dry run matched %d, %v; want %d", tc.name, n, err, tc.want)
		}
	}

	n, err := st.QueuePurl(ctx, PurlRescan{Prefix: "pkg:pypi/litellm", Class: "hostile", Limit: 10}, false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Priority{
		hexOf(digestOf("bad")):           QueueRequested,
		hexOf(digestOf("proxy")):         QueueRequested,
		hexOf(digestOf("old")):           QueueRequested,
		hexOf(digestOf("stale queued")):  QueueRequested, // raised
		hexOf(digestOf("upload queued")): QueueUpload,    // left ahead
	}
	if got := priorities(ctx, t, st); n != 4 || !maps.Equal(got, want) {
		t.Fatalf("queued %d: %v, want 4: %v", n, got, want)
	}
	if n, err = st.QueuePurl(ctx, PurlRescan{Prefix: "pkg:pypi/litellm", Class: "hostile", Limit: 10}, false); err != nil || n != 0 {
		t.Errorf("rerun queued %d, %v; want 0", n, err)
	}
}

// The limit spends itself on the newest files.
func TestQueuePurlLimit(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	pkg := func(bytes string) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) { f.pkg = "pkg:pypi/litellm" })
	}
	world(ctx, t, st, pkg("oldest"), pkg("middle"), pkg("newest"))
	n, err := st.QueuePurl(ctx, PurlRescan{Prefix: "pkg:pypi/litellm", Limit: 2}, false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Priority{
		hexOf(digestOf("newest")): QueueRequested,
		hexOf(digestOf("middle")): QueueRequested,
	}
	if got := priorities(ctx, t, st); n != 2 || !maps.Equal(got, want) {
		t.Fatalf("queued %d: %v, want %v", n, got, want)
	}
}

// Missing or malformed arguments are refused rather than widened.
func TestQueuePurlRefusesBadArguments(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	for name, q := range map[string]PurlRescan{
		"empty":     {Limit: 10},
		"no scheme": {Prefix: "pypi/litellm", Limit: 10},
		"type only": {Prefix: "pkg:pypi/", Limit: 10},
		"no type":   {Prefix: "pkg:/litellm", Limit: 10},
		"class":     {Prefix: "pkg:pypi/litellm", Class: "benign", Limit: 10},
		"limit":     {Prefix: "pkg:pypi/litellm"},
	} {
		if _, err := st.QueuePurl(ctx, q, false); err == nil {
			t.Errorf("%s: accepted %+v", name, q)
		}
	}
}
