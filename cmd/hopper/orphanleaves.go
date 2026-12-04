package main

// drop-orphan-leaves removes the leaves scan uploaded with no parent. A leaf
// (a payload carved or decoded out of a file) gets its parent from its
// holder's result. From 2026-12-03 scan also uploaded the leaves its result
// did not list, and those landed as top-level files that nobody published.
// See store.Store.OrphanLeaves for what counts as one.
//
// Run it only once no client still uploads them: a leaf dropped while the
// broken scan runs comes straight back. The default is a look; nothing is
// removed without -apply. The store holds the catalog, not the files, so the
// paths of the dropped bytes are written to -paths for removal by hand.

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

// orphanLeavesSince is when scan began uploading unlisted leaves.
const orphanLeavesSince = "2026-12-03"

func cmdDropOrphanLeaves(ctx context.Context) error {
	f := flag.NewFlagSet("drop-orphan-leaves", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string (default: $DATABASE_URL)")
	storeSchema := f.String("store", "verdict", "schema holding the verdict tables")
	sinceRaw := f.String("since", orphanLeavesSince, "only leaves created at or after this, RFC3339 or YYYY-MM-DD")
	batch := f.Int("batch", 1000, "leaves per transaction (1–10000)")
	apply := f.Bool("apply", false, "drop the leaves; default is a read-only look")
	pathsFile := f.String("paths", "orphan-leaf-paths.txt", "append the stored paths of the leaves found here, one per line")
	parseFlags(f, os.Args[2:])

	since, err := time.Parse(time.RFC3339, *sinceRaw)
	if err != nil {
		if since, err = time.Parse(time.DateOnly, *sinceRaw); err != nil {
			return fmt.Errorf("drop-orphan-leaves: -since %q: want RFC3339 or YYYY-MM-DD", *sinceRaw)
		}
	}
	if *batch < 1 || *batch > 10000 {
		return errors.New("drop-orphan-leaves: -batch must be 1–10000")
	}
	out, err := os.OpenFile(*pathsFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)

	st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *storeSchema)
	if err != nil {
		_ = out.Close() //nolint:errcheck // Preserve the original error.
		return err
	}
	defer pool.Close()

	found, paths, err := dropOrphanLeaves(ctx, st, since, *batch, *apply, w)
	if ferr := w.Flush(); err == nil {
		err = ferr
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	verb := "found"
	if *apply {
		verb = "dropped"
	}
	writeStdoutf("%s %d orphan leaves since %s; %d stored paths appended to %s\n",
		verb, found, since.Format(time.RFC3339), paths, *pathsFile)
	return err
}

// dropOrphanLeaves walks the orphan leaves in batches, in id order, writing
// each batch's stored paths to w, and returns how many leaves and paths it
// saw. It stops at the first empty batch.
func dropOrphanLeaves(ctx context.Context, st *store.Store, since time.Time, limit int, apply bool, w *bufio.Writer) (found, paths int, err error) {
	var after int64
	for {
		b, err := st.OrphanLeaves(ctx, since, after, limit, apply)
		if err != nil {
			return found, paths, err
		}
		if len(b.IDs) == 0 {
			return found, paths, nil
		}
		for _, p := range b.Paths {
			if _, err := w.WriteString(p + "\n"); err != nil {
				return found, paths, err
			}
		}
		found += len(b.IDs)
		paths += len(b.Paths)
		slog.Info("orphan leaves", "batch", len(b.IDs), "paths", len(b.Paths), "total", found,
			"last_id", b.Last, "apply", apply)
		after = b.Last
	}
}
