package main

// repair-feeds gives ruled uploads their feeds back. Until 2026-12-13 the
// walker read a ruled upload's path (good/foraged-promote/scan/pkg/cargo/…)
// with the producer as the runtime, so the package type came out as the feed
// and every walk wrote it over the location's real one (see parseRuledDirs).
// A fixed walk cannot undo that: an upload's path names no feed, and no feed
// never overwrites one. Each location below a ruled tree's upload coordinate
// tier whose feed is its package type, and not what the producer's sidecar
// claims, gets the sidecar's feed back, or none (store.RestoreUploadFeeds).
//
// Run it once the fixed walker is deployed, or the next walk writes the types
// back. The default is a look: it counts what it would change and changes
// nothing. -apply writes. -prefix and -after resume a run from its last log.

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"slices"
	"time"
)

// ruledUploadTiers are the coordinate tiers the walker misread: every tree a
// ruling files a sample under with forager's marker or a promotion marker,
// below each producer that uploads (forager's own files carry their feed in
// the path, and a fixed walk restores those).
func ruledUploadTiers() []string {
	trees := []string{promoteGoodTree, promoteBadTree, sightedTree}
	for _, m := range promotionTrees {
		if m != "foraged-promote" && m != "foraged-quarantine" {
			trees = append(trees, reviewPool+"/"+m)
		}
	}
	var tiers []string
	for _, tree := range trees {
		for _, producer := range uploadProducers {
			if producer != "forager" {
				tiers = append(tiers, tree+"/"+producer+"/"+coordinateTier+"/")
			}
		}
	}
	return tiers
}

func cmdRepairFeeds(ctx context.Context) error {
	f := flag.NewFlagSet("repair-feeds", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string (default: $DATABASE_URL)")
	storeSchema := f.String("store", "verdict", "schema holding the verdict tables")
	from := f.String("prefix", "", "start at this tier (resume from a logged prefix); default the first")
	after := f.String("after", "", "start past this path within -prefix (resume from a logged last_path)")
	batch := f.Int("batch", 5000, "locations per page (1–50000)")
	apply := f.Bool("apply", false, "write the restored feeds; default is a read-only look")
	parseFlags(f, os.Args[2:])
	if *batch < 1 || *batch > 50000 {
		return errors.New("repair-feeds: -batch must be 1–50000")
	}
	tiers := ruledUploadTiers()
	start := 0
	if *from != "" {
		if start = slices.Index(tiers, *from); start < 0 {
			return errors.New("repair-feeds: -prefix is not one of the ruled upload tiers")
		}
	} else if *after != "" {
		return errors.New("repair-feeds: -after needs -prefix")
	}

	st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *storeSchema)
	if err != nil {
		return err
	}
	defer pool.Close()

	began := time.Now()
	var total int64
	for i, prefix := range tiers[start:] {
		last, found := "", int64(0)
		if i == 0 {
			last = *after
		}
		for {
			next, n, err := st.RestoreUploadFeeds(ctx, prefix, last, *batch, *apply)
			if err != nil {
				return err
			}
			if next == last {
				break
			}
			last, found = next, found+n
			slog.Info("repair-feeds", "prefix", prefix, "found", found, "last_path", last, "apply", *apply)
		}
		writeStdoutf("%-48s %d\n", prefix, found)
		total += found
	}
	took := time.Since(began).Round(time.Second)
	if !*apply {
		writeStdoutf("\n%d location(s) carry their package type as feed; nothing written (-apply to restore them) in %s\n", total, took)
		return nil
	}
	writeStdoutf("\nrestored %d location feed(s) in %s\n", total, took)
	return nil
}
