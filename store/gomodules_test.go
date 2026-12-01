package store

import (
	"maps"
	"testing"
	"time"
)

// TestQueueGoModules locks the go_module backfill's selection: Go-named zips on
// disk scanned before the cutoff are queued as an operator's rescan, the limit
// spends itself on the newest, and a re-run queues nothing twice.
func TestQueueGoModules(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	goZip := func(bytes string, scanned time.Duration) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) {
			f.fileType, f.pkg, f.version, f.scanned = "zip", "pkg:golang/example.com/"+bytes, "v1.0.0", scanned
		})
	}
	// Stored in this order, so ids rise down the list: "newest" is last.
	world(ctx, t, st,
		with(goZip("typed", 48*hour), func(f *fixture) { f.fileType = "go_module" }), // already retyped
		goZip("oldest", 48*hour),
		goZip("middle", 48*hour),
		goZip("rescanned", hour), // scanned since the cutoff
		with(goZip("npm zip", 48*hour), func(f *fixture) { f.pkg = "pkg:npm/zip" }),
		with(goZip("off disk", 48*hour), func(f *fixture) { f.created = -1 }), // world gives it no path
		with(goZip("unscanned", 0), func(f *fixture) { f.atomscan = "" }),     // no scans row, as a member
		goZip("already queued", 48*hour),
		goZip("newest", 48*hour),
	)
	enqueue(ctx, t, st, QueueNew, digestOf("already queued"))

	start := time.Now().Add(-30 * hour) // the cutoff
	matched, err := st.QueueGoModules(ctx, start, "", 0, true)
	if err != nil || matched != 3 {
		t.Fatalf("dry run matched %d, %v; want oldest, middle and newest", matched, err)
	}

	n, err := st.QueueGoModules(ctx, start, "", 2, false)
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

	if n, err = st.QueueGoModules(ctx, start, "", 10, false); err != nil || n != 1 {
		t.Fatalf("second run queued %d, %v; want only oldest", n, err)
	}
	if n, err = st.QueueGoModules(ctx, start, "", 10, false); err != nil || n != 0 {
		t.Errorf("rerun queued %d, %v; want 0", n, err)
	}
}

// A label narrows the backfill to files so labelled.
func TestQueueGoModulesByLabel(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	goZip := func(bytes, label string) *fixture {
		return with(base(bytes, label), func(f *fixture) {
			f.fileType, f.pkg, f.scanned = "zip", "pkg:golang/example.com/"+bytes, 48*hour
		})
	}
	world(ctx, t, st, goZip("bad one", "bad"), goZip("unknown one", "unknown"), goZip("good one", "good"))
	cutoff := time.Now().Add(-30 * hour)
	if n, err := st.QueueGoModules(ctx, cutoff, "bad", 0, true); err != nil || n != 1 {
		t.Fatalf("dry run for bad matched %d, %v; want 1", n, err)
	}
	n, err := st.QueueGoModules(ctx, cutoff, "bad", 10, false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Priority{hexOf(digestOf("bad one")): QueueRequested}
	if got := priorities(ctx, t, st); n != 1 || !maps.Equal(got, want) {
		t.Fatalf("queued %d: %v, want %v", n, got, want)
	}
}

// The rescan is what retypes a file: a result naming go_module replaces the
// zip its earlier scan stored.
func TestWriteRetypesZipToGoModule(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	r := archive()
	r.files[0]["type"] = "go_module"
	if _, err := st.pool.Exec(ctx, `INSERT INTO samples (sha256, size_bytes, file_type) VALUES ($1, 4000, 'zip')`,
		digestOf("package bytes")); err != nil {
		t.Fatal(err)
	}
	if got := r.write(ctx, t, st); got.Retyped != 1 {
		t.Errorf("stats %+v, want the package retyped", got)
	}
	var fileType string
	if err := st.pool.QueryRow(ctx, `SELECT file_type FROM samples WHERE sha256 = $1`,
		digestOf("package bytes")).Scan(&fileType); err != nil || fileType != "go_module" {
		t.Errorf("file_type %q, %v; want go_module", fileType, err)
	}
}

// A queue still in the 0-to-6 numbering is refused: the hopper serving it
// would sort QueueRequested's 20 after every first scan.
func TestQueueGoModulesRefusesUnspacedQueue(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	world(ctx, t, st,
		with(base("module", "unknown"), func(f *fixture) {
			f.fileType, f.pkg, f.scanned = "zip", "pkg:golang/example.com/m", 48*hour
		}),
		base("first scan", "unknown"),
	)
	enqueue(ctx, t, st, Priority(4), digestOf("first scan")) // the old QueueNew
	cutoff := time.Now().Add(-30 * hour)
	if n, err := st.QueueGoModules(ctx, cutoff, "", 10, false); err == nil || n != 0 {
		t.Fatalf("queued %d, err %v; want a refusal", n, err)
	}
	if n, err := st.QueueGoModules(ctx, cutoff, "", 10, true); err != nil || n != 1 {
		t.Fatalf("dry run %d, %v; want it to count regardless", n, err)
	}
	if err := st.respace(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := st.QueueGoModules(ctx, cutoff, "", 10, false); err != nil || n != 1 {
		t.Fatalf("after respace queued %d, %v; want 1", n, err)
	}
}
