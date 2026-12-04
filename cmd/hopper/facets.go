package main

// backfill-facets files every scanned file under its facets: its ecosystem
// and the sources it came from (store/facets.go), then prunes the sources the
// vocabulary no longer spells. Writers file each file as they scan or see it,
// so this is needed once, after the facet tables are created, and again to
// settle a file whose name or file type changed, or after the source
// vocabulary changes; run it once every writer runs the new vocabulary. It is
// resumable: -after continues past the last id a run logged.

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"time"
)

func cmdBackfillFacets(ctx context.Context) error {
	f := flag.NewFlagSet("backfill-facets", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string (default: $DATABASE_URL)")
	storeSchema := f.String("store", "verdict", "schema holding the verdict tables")
	after := f.Int64("after", 0, "start past this sample id (resume from a logged last_id)")
	batch := f.Int("batch", 2000, "files per transaction (1–10000)")
	parseFlags(f, os.Args[2:])
	if *batch < 1 || *batch > 10000 {
		return errors.New("backfill-facets: -batch must be 1–10000")
	}

	st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *storeSchema)
	if err != nil {
		return err
	}
	defer pool.Close()

	start, last, total := time.Now(), *after, 0
	for {
		next, filed, err := st.FileFacets(ctx, last, *batch)
		if err != nil {
			return err
		}
		if next == last {
			break
		}
		last, total = next, total+filed
		slog.Info("backfill-facets", "filed", filed, "total", total, "last_id", last)
	}
	// Only a walk from the start has refiled every file under the names that
	// replace the stale ones.
	var pruned []string
	if *after == 0 {
		if pruned, err = st.PruneFacets(ctx); err != nil {
			return err
		}
		for _, name := range pruned {
			slog.Info("backfill-facets: pruned", "facet", name)
		}
	}
	writeStdoutf("filed %d scanned files under their facets and pruned %d stale sources in %s\n",
		total, len(pruned), time.Since(start).Round(time.Second))
	return nil
}
