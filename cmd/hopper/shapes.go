package main

// backfill-shapes copies each atomscan report's malecule formula, and its
// shape, into its verdict's summary, where the feed groups and searches by
// them (store/mol.go). Writers copy both as they store a report, so this is
// needed once, for the verdicts stored before they did; run it once every
// writer does. It is resumable: -after continues past the last id a run
// logged.

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"time"
)

func cmdBackfillShapes(ctx context.Context) error {
	f := flag.NewFlagSet("backfill-shapes", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string (default: $DATABASE_URL)")
	storeSchema := f.String("store", "verdict", "schema holding the verdict tables")
	after := f.Int64("after", 0, "start past this sample id (resume from a logged last_id)")
	batch := f.Int("batch", 500, "verdicts read per round (1–10000); each reads its report")
	parseFlags(f, os.Args[2:])
	if *batch < 1 || *batch > 10000 {
		return errors.New("backfill-shapes: -batch must be 1–10000")
	}

	st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *storeSchema)
	if err != nil {
		return err
	}
	defer pool.Close()

	start, last, total := time.Now(), *after, int64(0)
	for {
		next, filled, err := st.FillShapes(ctx, last, *batch)
		if err != nil {
			return err
		}
		if next == last {
			break
		}
		last, total = next, total+filled
		slog.Info("backfill-shapes", "filled", filled, "total", total, "last_id", last)
	}
	writeStdoutf("filled the molecule of %d verdicts in %s\n", total, time.Since(start).Round(time.Second))
	return nil
}
