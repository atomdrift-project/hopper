package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3" // register sqlite3 driver
)

// cacheKey identifies a file by filesystem identity. Device+inode is unique
// across mount points; size+mtime detect content changes.
type cacheKey struct {
	dev   uint64
	inode uint64
	size  int64
	mtime int64 // UnixNano
}

// fileKey is the cache key of the file info describes.
func fileKey(info os.FileInfo) cacheKey {
	dev, inode := fileStat(info)
	return cacheKey{dev: dev, inode: inode, size: info.Size(), mtime: info.ModTime().UnixNano()}
}

// cacheEntry is what the cache knows of one file: its digest and whether the
// catalog holds the sample, or that postdoc found it is not a sample at all.
// The inserted flag lets the walk skip batch inserts for files that haven't
// changed since the last successful run.
type cacheEntry struct {
	sha256   [32]byte
	inserted bool
	// notSampleAt is when postdoc found the file is not a sample, in Unix
	// seconds; zero for a sample. Remembering it spares every full walk from
	// reading the millions of files in the pools that are not samples.
	notSampleAt int64
}

// hashCache is a SQLite-persisted cache mapping file identity → sha256.
// Entries the walk still has work for live in memory, so most lookups do no
// I/O; the rest, files already catalogued or found not to be samples, are
// served from SQLite once written there, keeping memory proportional to
// pending work rather than to the corpus. New entries are buffered and
// flushed to SQLite in batches.
type hashCache struct {
	db *sql.DB
	// mem holds the entries not yet inserted, and every entry until the flush
	// that writes it commits: an entry SQLite does not have yet must still be
	// found, or the walk reads the file again.
	mem     map[cacheKey]cacheEntry
	dirty   []dirtyEntry // entries pending write, oldest first
	mu      sync.Mutex
	flushMu sync.Mutex
	queued  atomic.Bool
}

type dirtyEntry struct {
	key   cacheKey
	entry cacheEntry
}

const writeBatchSize = 5000

// notSampleRecheck is how long postdoc's word that a file is not a sample
// stands before the walk asks again, since a postdoc that learns a new file
// type turns some of them into samples. Each file waits this long plus up to
// as long again, spread by inode, so the millions one full walk finds come due
// across a month instead of all in one walk.
const notSampleRecheck = 30 * 24 * time.Hour

// openHashCache opens (or creates) a hash cache at the given path and
// preloads all entries into memory for O(1) lookups.
func openHashCache(ctx context.Context, path string) (*hashCache, error) {
	db, err := sql.Open("sqlite3", path+"?_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("hashcache: open: %w", err)
	}

	_, err = db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS hash_cache (
		dev     INTEGER NOT NULL,
		inode   INTEGER NOT NULL,
		size    INTEGER NOT NULL,
		mtime   INTEGER NOT NULL,
		sha256  TEXT NOT NULL,
		PRIMARY KEY (dev, inode)
	)`)
	if err != nil {
		if closeErr := db.Close(); closeErr != nil {
			slog.Warn("hashcache: close after create failure", "error", closeErr)
		}
		return nil, fmt.Errorf("hashcache: create table: %w", err)
	}
	// Migrations: each fails harmlessly once its column exists.
	//nolint:errcheck,gosec // ALTER TABLE fails harmlessly if column already exists.
	db.ExecContext(ctx, `ALTER TABLE hash_cache ADD COLUMN inserted INTEGER NOT NULL DEFAULT 0`)
	//nolint:errcheck,gosec // ALTER TABLE fails harmlessly if column already exists.
	db.ExecContext(ctx, `ALTER TABLE hash_cache ADD COLUMN not_sample_at INTEGER NOT NULL DEFAULT 0`)

	c := &hashCache{db: db, mem: make(map[cacheKey]cacheEntry)}
	if err := c.load(ctx); err != nil {
		if closeErr := db.Close(); closeErr != nil {
			slog.Warn("hashcache: close after load failure", "error", closeErr)
		}
		return nil, err
	}
	return c, nil
}

// load reads non-inserted cache rows into memory for fast lookup. Already-
// inserted entries and files that are not samples (the vast majority at scale)
// stay in SQLite and are queried on demand, keeping memory usage proportional
// to pending work rather than total dataset size.
func (c *hashCache) load(ctx context.Context) error {
	rows, err := c.db.QueryContext(ctx,
		`SELECT dev, inode, size, mtime, sha256 FROM hash_cache WHERE inserted = 0 AND not_sample_at = 0`)
	if err != nil {
		return fmt.Errorf("hashcache: load: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			slog.Warn("hashcache: close rows", "error", closeErr)
		}
	}()

	for rows.Next() {
		var k cacheKey
		var dev, inode int64
		var shaHex string
		if err := rows.Scan(&dev, &inode, &k.size, &k.mtime, &shaHex); err != nil {
			return fmt.Errorf("hashcache: scan: %w", err)
		}
		k.dev, k.inode = fsID(dev), fsID(inode)
		var sha [32]byte
		if _, err := hex.Decode(sha[:], []byte(shaHex)); err != nil {
			return fmt.Errorf("hashcache: decode sha: %w", err)
		}
		c.mem[k] = cacheEntry{sha256: sha}
	}

	var total int
	if err := c.db.QueryRowContext(ctx, `SELECT count(*) FROM hash_cache`).Scan(&total); err == nil {
		slog.Info("hash cache loaded", "in_memory", len(c.mem), "on_disk", total)
	} else {
		slog.Info("hash cache loaded", "in_memory", len(c.mem))
	}
	return rows.Err()
}

// lookup reports what the cache knows of the file k names. ok is false when
// it knows nothing; a hit with an empty sha256Hex is a file postdoc found is
// not a sample, until notSampleRecheck passes. A caller that only wants a
// digest can test sha256Hex alone and treat that answer as a miss. The
// in-memory map is checked first, then SQLite, which holds every entry the
// map has let go. Safe for concurrent use.
func (c *hashCache) lookup(ctx context.Context, k cacheKey) (sha256Hex string, inserted bool, ok bool) {
	c.mu.Lock()
	e, ok := c.mem[k]
	c.mu.Unlock()
	if !ok {
		err := c.db.QueryRowContext(ctx,
			`SELECT sha256, not_sample_at FROM hash_cache WHERE dev = ? AND inode = ? AND size = ? AND mtime = ?`,
			sqliteID(k.dev), sqliteID(k.inode), k.size, k.mtime).Scan(&sha256Hex, &e.notSampleAt)
		if err != nil {
			return "", false, false
		}
		if e.notSampleAt == 0 {
			// The map keeps every entry not yet inserted, so one SQLite
			// alone holds is catalogued.
			return sha256Hex, true, true
		}
	}
	if e.notSampleAt != 0 {
		recheck := notSampleRecheck + time.Duration(k.inode%30)*24*time.Hour
		return "", false, time.Since(time.Unix(e.notSampleAt, 0)) < recheck
	}
	return hex.EncodeToString(e.sha256[:]), e.inserted, true
}

// store records the digest of the file k names. inserted says the catalog
// already holds the sample, as it does for bytes hopper has just moved.
func (c *hashCache) store(ctx context.Context, k cacheKey, sha256Hex string, inserted bool) {
	var sha [32]byte
	if _, err := hex.Decode(sha[:], []byte(sha256Hex)); err != nil {
		slog.Warn("hashcache: decode digest", "error", err)
		return
	}
	c.put(ctx, k, cacheEntry{sha256: sha, inserted: inserted})
}

// storeNotSample records that postdoc found the file k names is not a sample.
func (c *hashCache) storeNotSample(ctx context.Context, k cacheKey) {
	c.put(ctx, k, cacheEntry{notSampleAt: time.Now().Unix()})
}

// put adds an entry to the in-memory cache and the dirty buffer, flushing to
// SQLite when the buffer reaches writeBatchSize.
func (c *hashCache) put(ctx context.Context, k cacheKey, e cacheEntry) {
	c.mu.Lock()
	c.mem[k] = e
	c.dirty = append(c.dirty, dirtyEntry{key: k, entry: e})
	shouldFlush := len(c.dirty) >= writeBatchSize
	c.mu.Unlock()
	if shouldFlush {
		c.requestFlush(ctx)
	}
}

// markInserted marks cache entries as successfully inserted into the samples DB.
// The flag is persisted on the next flush so future startups can skip re-inserting;
// that flush also lets the entries go from memory, since SQLite then serves them.
func (c *hashCache) markInserted(ctx context.Context, keys []cacheKey) {
	c.mu.Lock()
	for _, k := range keys {
		if e, ok := c.mem[k]; ok && !e.inserted && e.notSampleAt == 0 {
			e.inserted = true
			c.mem[k] = e
			c.dirty = append(c.dirty, dirtyEntry{key: k, entry: e})
		}
	}
	shouldFlush := len(c.dirty) >= writeBatchSize
	c.mu.Unlock()
	if shouldFlush {
		c.requestFlush(ctx)
	}
}

func (c *hashCache) requestFlush(ctx context.Context) {
	if !c.queued.CompareAndSwap(false, true) {
		return
	}

	go func() {
		defer c.queued.Store(false)
		c.flush(context.WithoutCancel(ctx))
	}()
}

// flush writes buffered entries to SQLite in a single transaction.
func (c *hashCache) flush(ctx context.Context) {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()

	c.mu.Lock()
	batch := c.dirty
	c.dirty = nil
	c.mu.Unlock()

	if len(batch) == 0 {
		return
	}

	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		c.requeue(batch)
		slog.Warn("hashcache: begin tx", "error", err)
		return
	}
	stmt, err := tx.PrepareContext(ctx,
		`INSERT OR REPLACE INTO hash_cache (dev, inode, size, mtime, sha256, inserted, not_sample_at) VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		if rollbackErr := tx.Rollback(); rollbackErr != nil {
			slog.Warn("hashcache: rollback after prepare failure", "error", rollbackErr)
		}
		c.requeue(batch)
		slog.Warn("hashcache: prepare", "error", err)
		return
	}
	defer func() {
		if closeErr := stmt.Close(); closeErr != nil {
			slog.Warn("hashcache: close statement", "error", closeErr)
		}
	}()
	for _, d := range batch {
		// A file that is not a sample has no digest. It is written as
		// inserted, which keeps it out of every load, so a hopper that
		// predates not_sample_at reads it back as a miss, never as a sample
		// with an empty digest.
		sha, ins := hex.EncodeToString(d.entry.sha256[:]), 0
		if d.entry.notSampleAt != 0 {
			sha = ""
		}
		if d.entry.inserted || d.entry.notSampleAt != 0 {
			ins = 1
		}
		if _, execErr := stmt.ExecContext(ctx,
			sqliteID(d.key.dev), sqliteID(d.key.inode), d.key.size, d.key.mtime, sha, ins, d.entry.notSampleAt); execErr != nil {
			if rollbackErr := tx.Rollback(); rollbackErr != nil {
				slog.Warn("hashcache: rollback after write failure", "error", rollbackErr)
			}
			c.requeue(batch)
			slog.Warn("hashcache: batch write failed; retained for retry", "total", len(batch), "error", execErr)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		c.requeue(batch)
		slog.Warn("hashcache: commit", "error", err)
		return
	}
	// SQLite answers for these now. Let go of each unless a newer entry for
	// the same file has replaced it meanwhile.
	c.mu.Lock()
	for _, d := range batch {
		if (d.entry.inserted || d.entry.notSampleAt != 0) && c.mem[d.key] == d.entry {
			delete(c.mem, d.key)
		}
	}
	c.mu.Unlock()
}

// requeue restores a failed batch ahead of entries accumulated while it was
// being written. Keeping the older entries first means a newer update for the
// same filesystem identity is applied last and remains authoritative.
func (c *hashCache) requeue(batch []dirtyEntry) {
	c.mu.Lock()
	c.dirty = append(batch, c.dirty...)
	c.mu.Unlock()
}

// sqliteID maps an opaque unsigned filesystem identifier into SQLite's signed
// INTEGER domain without losing bits. Casting back to uint64 on load restores
// the exact device/inode value, including IDs whose high bit is set on ZFS.
func sqliteID(v uint64) int64 { return int64(v) } //nolint:gosec // G115: reinterpreted, not narrowed; fsID is the exact inverse

// fsID is the inverse of [sqliteID]: it reinterprets a stored SQLite INTEGER as
// the filesystem identifier it was written from. No value is lost either way —
// the two casts round-trip every uint64, including the high-bit IDs ZFS emits.
func fsID(v int64) uint64 { return uint64(v) } //nolint:gosec // G115: reinterpreted, not narrowed; see above

// close flushes remaining entries and closes the database.
func (c *hashCache) close(ctx context.Context) {
	// Shutdown normally follows cancellation of the load context. Cache writes
	// are local and idempotent, so let the final flush finish independently.
	c.flush(context.WithoutCancel(ctx))
	if c.db != nil {
		if err := c.db.Close(); err != nil {
			slog.Warn("hashcache: close", "error", err)
		}
	}
}

// fileStat returns the device and inode numbers from an os.FileInfo via
// Stat_t. The device value is normalized to uint64 by statDev (defined in
// platform-specific files) because Stat_t.Dev is uint64 on Linux but int32
// on darwin.
func fileStat(info os.FileInfo) (dev, inode uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return statDev(st), st.Ino
	}
	return 0, 0
}
