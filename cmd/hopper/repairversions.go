package main

// repair-versions corrects the releases walks stored before the forager
// layout marker was recognised (2026-09-07). Those walks fell back to
// ParseFilename's joint split, which cannot tell a digit-bearing name from its
// version: @girs/abi-3.0's 4.7.0 was stored as "3.0-4.7.0". Ingest only ever
// fills an empty version, so seeing the file again never fixed it, and no
// claim naming the real release matched the row.
//
// A version is rewritten only when the name-anchored split of the file's name
// gives a release that the stored version is exactly, behind a tail of the
// package's own name (pkgparse.RepairVersion). The package name is the one the
// producer's sidecar claims, else the one the path spells. Corrected files a
// sighting now names are cited, as ingest cites a file newly given a release.
//
// The default is a look: it lists what it would change and changes nothing.
// -apply writes. It is resumable: -after continues past the last id a run
// logged.

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"path"
	"time"

	"github.com/atomdrift-project/hopper/pkgparse"
	"github.com/atomdrift-project/hopper/store"
)

func cmdRepairVersions(ctx context.Context) error {
	f := flag.NewFlagSet("repair-versions", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string (default: $DATABASE_URL)")
	storeSchema := f.String("store", "verdict", "schema holding the verdict tables")
	after := f.Int64("after", 0, "start past this sample id (resume from a logged last_id)")
	batch := f.Int("batch", 5000, "sample ids per page (1–50000)")
	apply := f.Bool("apply", false, "write the corrections; default is a read-only look")
	parseFlags(f, os.Args[2:])
	if *batch < 1 || *batch > 50000 {
		return errors.New("repair-versions: -batch must be 1–50000")
	}

	st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *storeSchema)
	if err != nil {
		return err
	}
	defer pool.Close()

	start, last := time.Now(), *after
	var found, changed int64
	for {
		rows, next, err := st.VersionCandidates(ctx, last, *batch)
		if err != nil {
			return err
		}
		if next == last {
			break
		}
		fixes := versionFixes(rows)
		for _, fx := range fixes {
			writeStdoutf("%d  %s -> %s\n", fx.ID, fx.From, fx.To)
		}
		found += int64(len(fixes))
		if *apply {
			n, err := st.SetVersions(ctx, fixes)
			if err != nil {
				return err
			}
			changed += n
		}
		last = next
		slog.Info("repair-versions", "candidates", len(rows), "fixes", len(fixes), "found", found, "changed", changed, "last_id", last)
	}
	took := time.Since(start).Round(time.Second)
	if !*apply {
		writeStdoutf("\n%d version(s) hold a name tail; nothing written (-apply to correct them) in %s\n", found, took)
		return nil
	}
	writeStdoutf("\n%d version(s) hold a name tail; corrected %d in %s\n", found, changed, took)
	return nil
}

// versionFixes returns the corrections among rows: those whose stored version
// is the anchored release behind a tail of the package's name.
func versionFixes(rows []store.VersionRow) []store.VersionFix {
	var fixes []store.VersionFix
	for _, r := range rows {
		name := r.Name
		if name == "" {
			name = extractPathProvenance(r.Path, r.Label).pkg
		}
		if to, ok := pkgparse.RepairVersion(path.Base(r.Path), name, r.Version); ok {
			fixes = append(fixes, store.VersionFix{ID: r.ID, From: r.Version, To: to})
		}
	}
	return fixes
}
