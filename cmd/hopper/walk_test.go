package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// stubClassifier replaces postdoc with recognize, recording every path asked
// about, one slice per run.
func stubClassifier(t *testing.T, recognize func(paths []string) (map[string]string, error)) *[][]string {
	t.Helper()
	var runs [][]string
	original := classifyFiles
	classifyFiles = func(_ context.Context, paths []string) (map[string]string, error) {
		runs = append(runs, slices.Clone(paths))
		return recognize(paths)
	}
	t.Cleanup(func() { classifyFiles = original })
	return &runs
}

// walkAll runs enumerate over dir and returns what it emitted, by base name,
// and what it skipped.
func walkAll(t *testing.T, dir string, newerThan time.Time, cache *hashCache) (map[string]labeledPath, walkSkips, error) {
	t.Helper()
	got := make(map[string]labeledPath)
	skips, err := enumerate(t.Context(), dir, newerThan, cache, func(lp labeledPath) bool {
		got[filepath.Base(lp.path)] = lp
		return true
	})
	return got, skips, err
}

// The point of the walk: a file the hash cache knows is passed on with its
// digest and never shown to postdoc; a new one is classified, and emitted only
// if postdoc recognizes it.
func TestEnumerateClassifiesOnlyUnknownFiles(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	mustMkdirAll(t, filepath.Join(dir, "sub"))
	known, fresh, junk := filepath.Join(dir, "known.bin"), filepath.Join(dir, "sub", "fresh.bin"), filepath.Join(dir, "junk.txt")
	for _, p := range []string{known, fresh, junk} {
		mustWriteFile(t, p, []byte("sixteen bytes!!!"))
	}

	cache, err := openHashCache(ctx, filepath.Join(t.TempDir(), "hashcache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cache.close(ctx) })
	info, err := os.Stat(known)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("ab", 32)
	cache.store(ctx, fileKey(info), digest, false)

	runs := stubClassifier(t, func([]string) (map[string]string, error) {
		return map[string]string{fresh: "elf"}, nil
	})
	got, _, err := walkAll(t, dir, time.Time{}, cache)
	if err != nil {
		t.Fatal(err)
	}

	if want := [][]string{{junk, fresh}}; len(*runs) != 1 || !slices.Equal((*runs)[0], want[0]) {
		t.Errorf("postdoc asked about %v, want %v: only files the cache does not know", *runs, want)
	}
	if lp := got["known.bin"]; lp.sha256 != digest || lp.info == nil {
		t.Errorf("known file = %+v, want the cached digest and the walk's stat", lp)
	}
	if lp := got["fresh.bin"]; lp.fileType != "elf" || lp.sha256 != "" {
		t.Errorf("new file = %+v, want postdoc's type and no digest", lp)
	}
	if _, ok := got["junk.txt"]; ok || len(got) != 2 {
		t.Errorf("emitted %v, want known.bin and fresh.bin: an unrecognized file is not a sample", got)
	}
}

// A file postdoc does not recognize is not shown to it again, unless hopper
// could not open it: postdoc is silent about a file it cannot read, which is
// no answer.
func TestEnumerateRemembersNonSamples(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	locked, readme, sample := filepath.Join(dir, "locked.txt"), filepath.Join(dir, "readme.txt"), filepath.Join(dir, "sample.bin")
	for _, p := range []string{locked, readme, sample} {
		mustWriteFile(t, p, []byte("sixteen bytes!!!"))
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o600) }) //nolint:errcheck // lets TempDir clean up
	if f, err := os.Open(locked); err == nil {
		f.Close() //nolint:errcheck // read-only
		t.Skip("a file without permissions is still readable here (root)")
	}
	cache, err := openHashCache(ctx, filepath.Join(t.TempDir(), "hashcache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cache.close(ctx) })
	runs := stubClassifier(t, func([]string) (map[string]string, error) {
		return map[string]string{sample: "elf"}, nil
	})

	for range 2 {
		got, _, err := walkAll(t, dir, time.Time{}, cache)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := got["sample.bin"]; !ok || len(got) != 1 {
			t.Errorf("emitted %v, want sample.bin alone", got)
		}
	}
	// walkAll does not hash what it emits, so the sample is asked about again.
	want := [][]string{{locked, readme, sample}, {locked, sample}}
	if len(*runs) != 2 || !slices.Equal((*runs)[0], want[0]) || !slices.Equal((*runs)[1], want[1]) {
		t.Errorf("postdoc asked about %v, want %v", *runs, want)
	}
}

// Unknown files go to postdoc classifyBatch at a time, and every one is asked
// about exactly once.
func TestEnumerateBatchesClassification(t *testing.T) {
	dir := t.TempDir()
	const n = classifyBatch + 3
	for i := range n {
		mustWriteFile(t, filepath.Join(dir, fmt.Sprintf("f%04d.bin", i)), []byte("sixteen bytes!!!"))
	}
	runs := stubClassifier(t, func(paths []string) (map[string]string, error) {
		types := make(map[string]string, len(paths))
		for _, p := range paths {
			types[p] = "elf"
		}
		return types, nil
	})
	got, _, err := walkAll(t, dir, time.Time{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(*runs) != 2 || len((*runs)[0]) != classifyBatch || len((*runs)[1]) != 3 {
		sizes := make([]int, len(*runs))
		for i, r := range *runs {
			sizes[i] = len(r)
		}
		t.Errorf("batch sizes %v, want [%d 3]", sizes, classifyBatch)
	}
	if len(got) != n {
		t.Errorf("emitted %d files, want %d", len(got), n)
	}
}

// A Latin-1 name, as web crawls and older archives carry, is passed over: it
// never reaches postdoc, which would refuse the whole batch, and the walk
// stays whole so reconciliation still runs.
func TestEnumerateSkipsNonUTF8Paths(t *testing.T) {
	const latin1 = "Z\xfcrich.bin" // "Zürich.bin" in ISO 8859-1
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "ok.bin"), filepath.Join(dir, latin1)
	mustWriteFile(t, good, []byte("sixteen bytes!!!"))
	if err := os.WriteFile(bad, []byte("sixteen bytes!!!"), 0o644); err != nil {
		t.Skipf("filesystem refuses non-UTF-8 names: %v", err) // APFS
	}
	runs := stubClassifier(t, func(paths []string) (map[string]string, error) {
		types := make(map[string]string, len(paths))
		for _, p := range paths {
			if !utf8.ValidString(p) {
				return nil, errors.New("error: invalid UTF-8 was detected in one or more arguments")
			}
			types[p] = "elf"
		}
		return types, nil
	})
	got, skips, err := walkAll(t, dir, time.Time{}, nil)
	if err != nil {
		t.Fatalf("walk failed: %v; a file it cannot name must not cost reconciliation", err)
	}
	if want := (walkSkips{nonUTF8: 1}); skips != want {
		t.Errorf("skips = %+v, want %+v", skips, want)
	}
	if len(*runs) != 1 || !slices.Equal((*runs)[0], []string{good}) {
		t.Errorf("postdoc asked about %q, want only %q", *runs, good)
	}
	if _, ok := got["ok.bin"]; !ok || len(got) != 1 {
		t.Errorf("emitted %v, want only ok.bin", got)
	}
}

// An empty .hopper-noindex keeps the walk out of its directory and everything
// below it, and out of nothing else. One with content could be an upload, so it
// hides nothing.
func TestEnumerateSkipsNoIndexDirs(t *testing.T) {
	sample := []byte("sixteen bytes!!!")
	tests := []struct {
		name      string
		markerDir string
		content   []byte
		want      []string
	}{
		{"subdirectory", "marked", nil, []string{"beside.bin", "top.bin"}},
		{"pool root", ".", nil, nil},
		{"marker with content", "marked", sample, []string{"beside.bin", "deep.bin", "in.bin", "top.bin"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			mustMkdirAll(t, filepath.Join(dir, "marked", "below"))
			mustMkdirAll(t, filepath.Join(dir, "marked-not"))
			for _, p := range []string{"top.bin", "marked/in.bin", "marked/below/deep.bin", "marked-not/beside.bin"} {
				mustWriteFile(t, filepath.Join(dir, p), sample)
			}
			mustWriteFile(t, filepath.Join(dir, tt.markerDir, noIndexMarker), tt.content)
			stubClassifier(t, func(paths []string) (map[string]string, error) {
				types := make(map[string]string, len(paths))
				for _, p := range paths {
					if strings.HasSuffix(p, ".bin") {
						types[p] = "elf"
					}
				}
				return types, nil
			})

			got, skips, err := walkAll(t, dir, time.Time{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if skips != (walkSkips{}) {
				t.Errorf("skips = %+v, want none: a marked directory is not a fault", skips)
			}
			if names := slices.Sorted(maps.Keys(got)); !slices.Equal(names, tt.want) {
				t.Errorf("emitted %q, want %q", names, tt.want)
			}
		})
	}
}

// An incremental walk skips files older than its cutoff before anything else
// looks at them, and keeps one written in the cutoff's own second.
func TestEnumerateNewerThan(t *testing.T) {
	dir := t.TempDir()
	old, recent := filepath.Join(dir, "old.bin"), filepath.Join(dir, "recent.bin")
	cutoff := time.Now().Truncate(time.Second).Add(-time.Hour)
	for p, mtime := range map[string]time.Time{old: cutoff.Add(-time.Second), recent: cutoff.Add(300 * time.Millisecond)} {
		mustWriteFile(t, p, []byte("sixteen bytes!!!"))
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	useTestClassifier(t)
	got, _, err := walkAll(t, dir, cutoff.Add(500*time.Millisecond), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["recent.bin"]; !ok || len(got) != 1 {
		t.Errorf("emitted %v, want recent.bin alone", got)
	}
}

// A batch postdoc fails on is dropped and fails the walk, so nothing is
// inferred absent from it; the rest of the walk still goes through.
func TestEnumerateClassifyFailure(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	known, fresh := filepath.Join(dir, "known.bin"), filepath.Join(dir, "fresh.bin")
	for _, p := range []string{known, fresh} {
		mustWriteFile(t, p, []byte("sixteen bytes!!!"))
	}
	cache, err := openHashCache(ctx, filepath.Join(t.TempDir(), "hashcache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cache.close(ctx) })
	info, err := os.Stat(known)
	if err != nil {
		t.Fatal(err)
	}
	cache.store(ctx, fileKey(info), strings.Repeat("cd", 32), false)

	stubClassifier(t, func([]string) (map[string]string, error) { return nil, errors.New("postdoc fell over") })
	got, skips, err := walkAll(t, dir, time.Time{}, cache)
	if err != nil {
		t.Errorf("err = %v, want a failed batch skipped, not the walk failed", err)
	}
	if want := (walkSkips{unclassified: 1}); skips != want {
		t.Errorf("skips = %+v, want %+v: fresh.bin, whose batch failed", skips, want)
	}
	if _, ok := got["known.bin"]; !ok || len(got) != 1 {
		t.Errorf("emitted %v, want known.bin alone", got)
	}
}

// A file outside the size bounds is passed to hashFile, which counts it,
// without postdoc reading it first.
func TestEnumerateSkipsClassifyingOutOfBounds(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "tiny"), []byte("x"))
	runs := stubClassifier(t, func([]string) (map[string]string, error) { return map[string]string{}, nil })
	got, _, err := walkAll(t, dir, time.Time{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(*runs) != 0 {
		t.Errorf("postdoc asked about %v, want nothing", *runs)
	}
	if _, ok := got["tiny"]; !ok {
		t.Errorf("emitted %v, want tiny passed on for hashFile to count", got)
	}
}

// A walk whose root cannot be read fails rather than reporting an empty pool.
func TestEnumerateMissingRoot(t *testing.T) {
	if _, _, err := walkAll(t, filepath.Join(t.TempDir(), "absent"), time.Time{}, nil); err == nil {
		t.Fatal("want an error for a missing root")
	}
}
