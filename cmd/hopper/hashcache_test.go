package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTestHashCache(t *testing.T, path string) *hashCache {
	t.Helper()
	c, err := openHashCache(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A file postdoc found is not a sample is remembered across restarts without
// being held in memory, and a hopper that predates the column reads its row
// as a miss rather than as a sample with no digest.
func TestHashCacheRemembersNonSamples(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "cache.db")
	k := cacheKey{dev: 1, inode: 2, size: 300, mtime: fixedTime().UnixNano()}

	c := openTestHashCache(t, path)
	c.storeNotSample(ctx, k)
	if sha, inserted, ok := c.lookup(ctx, k); sha != "" || inserted || !ok {
		t.Errorf("before the flush: lookup = %q, %v, %v; want \"\", false, true", sha, inserted, ok)
	}
	c.close(ctx)

	c = openTestHashCache(t, path)
	defer c.close(ctx)
	if len(c.mem) != 0 {
		t.Errorf("loaded %d entries into memory, want none", len(c.mem))
	}
	if sha, inserted, ok := c.lookup(ctx, k); sha != "" || inserted || !ok {
		t.Errorf("after a restart: lookup = %q, %v, %v; want \"\", false, true", sha, inserted, ok)
	}
	var sha string
	var inserted int
	if err := c.db.QueryRowContext(ctx, `SELECT sha256, inserted FROM hash_cache`).Scan(&sha, &inserted); err != nil {
		t.Fatal(err)
	}
	if sha != "" || inserted != 1 {
		t.Errorf("row = %q, inserted %d; want no digest, inserted 1, which an older load skips", sha, inserted)
	}
}

// postdoc is asked again about a file that was not a sample once its answer
// is a month old, and the files one walk found come due on different days.
func TestHashCacheRechecksNonSamples(t *testing.T) {
	ctx := t.Context()
	c := openTestHashCache(t, filepath.Join(t.TempDir(), "cache.db"))
	defer c.close(ctx)
	day := 24 * time.Hour
	for _, tc := range []struct {
		inode uint64
		age   time.Duration
		want  bool
	}{
		{inode: 30, age: 29 * day, want: true},
		{inode: 30, age: 31 * day, want: false},
		{inode: 29, age: 31 * day, want: true},
		{inode: 29, age: 60 * day, want: false},
	} {
		k := cacheKey{dev: 1, inode: tc.inode, size: 300, mtime: fixedTime().UnixNano()}
		c.put(ctx, k, cacheEntry{notSampleAt: time.Now().Add(-tc.age).Unix()})
		if _, _, ok := c.lookup(ctx, k); ok != tc.want {
			t.Errorf("inode %d, %v old: known = %v, want %v", tc.inode, tc.age, ok, tc.want)
		}
	}
	c.flush(ctx)
	if len(c.mem) != 0 {
		t.Errorf("%d entries still in memory after the flush, want none", len(c.mem))
	}
}

// An entry stays findable from the moment it is stored: one marked inserted,
// or stored as inserted after a move, is let go from memory only once SQLite
// holds it.
func TestHashCacheInsertedStaysFoundUntilWritten(t *testing.T) {
	ctx := t.Context()
	c := openTestHashCache(t, filepath.Join(t.TempDir(), "cache.db"))
	defer c.close(ctx)
	walked := cacheKey{dev: 1, inode: 2, size: 300, mtime: fixedTime().UnixNano()}
	moved := cacheKey{dev: 3, inode: 4, size: 300, mtime: fixedTime().UnixNano()}
	sha := strings.Repeat("ab", 32)

	c.store(ctx, walked, sha, false)
	c.markInserted(ctx, []cacheKey{walked})
	c.store(ctx, moved, sha, true)
	check := func(when string) {
		t.Helper()
		for _, k := range []cacheKey{walked, moved} {
			if got, inserted, ok := c.lookup(ctx, k); got != sha || !inserted || !ok {
				t.Errorf("%s: inode %d = %q, %v, %v; want the digest, inserted", when, k.inode, got, inserted, ok)
			}
		}
	}
	check("before the flush")
	c.flush(ctx)
	if len(c.mem) != 0 {
		t.Errorf("%d entries still in memory after the flush, want none", len(c.mem))
	}
	check("after the flush")
}
