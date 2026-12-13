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
		{"unlabeled hostile", PurlRescan{Prefix: "pkg:pypi/litellm", Class: "hostile", Unlabeled: true}, 4},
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
		"no type":   {Prefix: "pkg:/litellm", Limit: 10},
		"url":       {Prefix: "https://pypi.org/", Limit: 10},
		"class":     {Prefix: "pkg:pypi/litellm", Class: "benign", Limit: 10},
		"both":      {Prefix: "pkg:pypi/litellm", Label: "bad", Unlabeled: true, Limit: 10},
		"limit":     {Prefix: "pkg:pypi/litellm"},
	} {
		if _, err := st.QueuePurl(ctx, q, false); err == nil {
			t.Errorf("%s: accepted %+v", name, q)
		}
	}
}

// --has-purl and --unsighted: every package file, or only those of one type,
// that no sighting names by digest or by a release it covers.
func TestQueuePurlUnsighted(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	pkg := func(bytes, name, version string) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) { f.pkg, f.version, f.atomscan = name, version, "hostile" })
	}
	world(ctx, t, st,
		pkg("by digest", "pkg:pypi/a", "1.0"),
		pkg("by release", "pkg:pypi/b", "1.0"),
		pkg("other release", "pkg:pypi/b", "2.0"),
		pkg("whole package", "pkg:pypi/c", "1.0"),
		pkg("unsighted", "pkg:pypi/d", "1.0"),
		pkg("pypix", "pkg:pypix/d", "1.0"),
		pkg("npm", "pkg:npm/d", "1.0"),
		with(pkg("benign", "pkg:pypi/e", "1.0"), func(f *fixture) { f.atomscan = "benign" }),
		pkg("url", "https://example.com/d.tgz", ""),
	)
	if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject, affected) VALUES
		('feed', $1, ''), ('feed', 'pkg:pypi/b', '1.0'), ('feed', 'pkg:pypi/c', '')`,
		hexOf(digestOf("by digest"))); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		q    PurlRescan
		want int64
	}{
		{"every package", PurlRescan{Prefix: "pkg:"}, 8},
		{"every hostile", PurlRescan{Prefix: "pkg:", Class: "hostile"}, 7},
		{"unsighted hostile", PurlRescan{Prefix: "pkg:", Class: "hostile", Unsighted: true}, 4},
		{"unsighted any", PurlRescan{Prefix: "pkg:", Unsighted: true}, 5},
		{"bare type", PurlRescan{Prefix: "pkg:pypi", Class: "hostile", Unsighted: true}, 2},
	} {
		if n, err := st.QueuePurl(ctx, tc.q, true); err != nil || n != tc.want {
			t.Errorf("%s: dry run matched %d, %v; want %d", tc.name, n, err, tc.want)
		}
	}
	n, err := st.QueuePurl(ctx, PurlRescan{Prefix: "pkg:pypi", Class: "hostile", Unsighted: true, Limit: 10}, false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Priority{
		hexOf(digestOf("other release")): QueueRequested,
		hexOf(digestOf("unsighted")):     QueueRequested,
	}
	if got := priorities(ctx, t, st); n != 2 || !maps.Equal(got, want) {
		t.Fatalf("queued %d: %v, want %v", n, got, want)
	}
}

// Unlabeled is unknown or sighted: a feed's claim is not a person's label.
func TestQueuePurlUnlabeled(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	pkg := func(bytes, label string) *fixture {
		return with(base(bytes, label), func(f *fixture) { f.pkg = "pkg:npm/x" })
	}
	world(ctx, t, st,
		pkg("unknown", "unknown"), pkg("sighted", "sighted"),
		pkg("good", "good"), pkg("bad", "bad"), pkg("inconclusive", "inconclusive"))
	if n, err := st.QueuePurl(ctx, PurlRescan{Prefix: "pkg:npm", Unlabeled: true}, true); err != nil || n != 2 {
		t.Errorf("matched %d, %v; want unknown and sighted", n, err)
	}
}
