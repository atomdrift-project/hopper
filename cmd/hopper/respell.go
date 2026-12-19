package main

// respell moves names and sighting subjects stored under an older canonical
// spelling onto today's (store.Store.Respell). Names and claims join by plain
// equality, so when the canonical form changes -- pkg:github began folding
// case on 2026-12-12 -- rows stored the old way stop meeting the new ones: a
// claim cites nothing, and one package's files are split between two names.
//
// Run it once every writer spells names the new way: one still on the old
// canonicaliser writes the old spelling back. The default is a look, read in
// a read-only transaction; -apply moves the rows and cites the files they
// now meet.

import (
	"context"
	"flag"
	"os"
	"strings"
)

func cmdRespell(ctx context.Context) error {
	f := flag.NewFlagSet("respell", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string (default: $DATABASE_URL)")
	storeSchema := f.String("store", "verdict", "schema holding the verdict tables")
	types := f.String("types", "github", "comma-separated purl types whose names and claims to respell")
	apply := f.Bool("apply", false, "move the rows; default is a read-only look")
	parseFlags(f, os.Args[2:])

	st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *storeSchema)
	if err != nil {
		return err
	}
	defer pool.Close()

	r, err := st.Respell(ctx, splitList(*types), *apply)
	if err != nil {
		return err
	}
	var renamed, folded, merged int
	for _, n := range r.Names {
		if n.Into != 0 {
			folded++
			writeStdoutf("name      %d %s -> %s (folds into %d)\n", n.ID, n.From, n.To, n.Into)
		} else {
			renamed++
			writeStdoutf("name      %d %s -> %s\n", n.ID, n.From, n.To)
		}
	}
	for _, g := range r.Sightings {
		how := ""
		if g.Merge {
			merged++
			how = " (merges)"
		}
		writeStdoutf("sighting  %s %s [%s] -> %s [%s]%s\n", g.Key.Source, g.Key.Subject, g.Key.Affected, g.To, g.Affected, how)
	}
	verb := "would move"
	if *apply {
		verb = "moved"
	}
	writeStdoutf("\n%s: %s %d names (%d renamed, %d folded, carrying %d samples and %d refs) and %d sightings (%d merged)\n",
		strings.Join(splitList(*types), ","), verb, len(r.Names), renamed, folded, r.Samples, r.Refs, len(r.Sightings), merged)
	return nil
}
