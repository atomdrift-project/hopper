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
// The other misreadings corrected are listed at pkgparse.CorrectVersion: PURL
// escapes left in a version, what FreeBSD ports and Arch add to a file's name,
// and OpenBSD packages, which forager named by file until 2026-12-19.
//
// It also files a Clojars library and a BSD port back under its whole name
// (pkgparse.CorrectName): the group and the category used to be dropped, which
// merged unrelated packages. It makes no difference whether respell has run.
//
// A lone Forager npm tarball can recover a missing identity when its
// directory, filename and version agree. The capture record stays absent.
//
// The default is a look: it lists what it would change and changes nothing.
// -apply writes. It is resumable: -after continues past the last id a run
// logged.

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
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
	through := f.Int64("through", 0, "stop at this sample id, inclusive (zero for no upper bound)")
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
	var found, changed, reversioned, renamed int64
	for *through == 0 || last < *through {
		rows, next, err := st.VersionCandidates(ctx, last, *batch)
		if err != nil {
			return err
		}
		if next == last {
			break
		}
		if *through != 0 && next > *through {
			next = *through
			for len(rows) > 0 && rows[len(rows)-1].ID > next {
				rows = rows[:len(rows)-1]
			}
		}
		fixes := versionFixes(rows)
		filed := make(map[int64]string, len(rows))
		for _, r := range rows {
			filed[r.ID] = r.Filed
		}
		for _, fx := range fixes {
			writeStdoutf("%s\n", describeFix(fx, filed[fx.ID]))
			if fx.Name != "" {
				renamed++
			}
			if fx.From != fx.To {
				reversioned++
			}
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
		writeStdoutf("\n%d release(s) were misread: %d version(s), %d name(s); nothing written (-apply to correct them) in %s\n",
			found, reversioned, renamed, took)
		return nil
	}
	writeStdoutf("\n%d release(s) were misread: %d version(s), %d name(s); corrected %d in %s\n",
		found, reversioned, renamed, changed, took)
	return nil
}

// describeFix says what a fix does to a file stored under name filed: always
// the package and its version, with an arrow at whichever changes.
func describeFix(fx store.VersionFix, filed string) string {
	change := func(from, to string) string {
		from = cmp.Or(from, "(none)")
		if to == "" || to == from {
			return from
		}
		return from + " -> " + to
	}
	return fmt.Sprintf("%d  %s  %s", fx.ID, change(filed, fx.Name), change(fx.From, fx.To))
}

// versionFixes returns the corrections among rows: those whose version or name
// is not the one their file and sidecar give.
func versionFixes(rows []store.VersionRow) []store.VersionFix {
	var fixes []store.VersionFix
	for _, r := range rows {
		name := r.Name
		if name == "" {
			name = extractPathProvenance(r.Path, r.Label).pkg
		}
		fix := store.VersionFix{
			ID: r.ID, From: r.Version, To: pkgparse.CorrectVersion(path.Base(r.Path), name, r.PURL, r.Version),
		}
		if full := pkgparse.CorrectName(r.Name, r.Filed); full != r.Filed {
			fix.Name = full
		}
		if r.Unidentified {
			fix.Name = foragerNPMIdentity(r.Path, fix.To)
			fix.MissingName = fix.Name != ""
		}
		if fix.To != fix.From || fix.Name != "" {
			fixes = append(fixes, fix)
		}
	}
	return fixes
}
