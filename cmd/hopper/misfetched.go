package main

// repair-misfetched corrects the files stored under a release that their
// download URL contradicts (pkgparse.ServedVersion). Between 2026-06-04 and
// 2026-08-26 forager fetched a package's current release when the one a feed
// named was gone, and claimed the one named; a file keeps the first release
// claimed for it, so the right one arriving later was only added beside it.
//
// The default is a look: it lists what is wrong and changes nothing. Each line
// is tab-separated: "file" for the file's own release or "also" for a further
// one (sample_releases), sample id, sha256, package, the release claimed, the
// release served, label, where the label came from, fetch date and URL. -apply
// files each file under the release served, and removes the further releases.
// Apply it only once the master settles versions at intake (settleVersion), or
// seeing an old sidecar again brings the wrong release back.
//
// Labels are left alone. A bad one here may rest on a claim about the release
// that was not fetched: demote-unsighted finds those once the release is right.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/pkgparse"
	"github.com/atomdrift-project/hopper/store"
)

func cmdRepairMisfetched(ctx context.Context) error {
	f := flag.NewFlagSet("repair-misfetched", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string (default: $DATABASE_URL)")
	storeSchema := f.String("store", "verdict", "schema holding the verdict tables")
	after := f.Int64("after", 0, "start past this sample id (resume from a logged last_id)")
	through := f.Int64("through", 0, "stop at this sample id, inclusive (zero for no upper bound)")
	batch := f.Int("batch", 50000, "sample ids per page (1–500000)")
	apply := f.Bool("apply", false, "write the corrections; default is a read-only look")
	parseFlags(f, os.Args[2:])
	if *batch < 1 || *batch > 500000 {
		return errors.New("repair-misfetched: -batch must be 1–500000")
	}

	st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *storeSchema)
	if err != nil {
		return err
	}
	defer pool.Close()

	start := time.Now()
	rows, err := st.MisfetchedReleases(ctx)
	if err != nil {
		return err
	}
	wrong, _, alsoBad := misfetched("also", rows)
	also := len(wrong)
	var refiled, dropped int64
	if *apply && also > 0 {
		if dropped, err = st.DropReleases(ctx, wrong); err != nil {
			return err
		}
	}

	last, files, filesBad := *after, 0, 0
	for *through == 0 || last < *through {
		rows, next, err := st.MisfetchedFiles(ctx, last, *batch)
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
		wrong, fixes, bad := misfetched("file", rows)
		if *apply && len(wrong) > 0 {
			n, err := st.SetVersions(ctx, fixes)
			if err != nil {
				return err
			}
			refiled += n
			if n, err = st.DropReleases(ctx, wrong); err != nil {
				return err
			}
			dropped += n
		}
		files, filesBad, last = files+len(wrong), filesBad+bad, next
		slog.Info("repair-misfetched", "candidates", len(rows), "found", files, "refiled", refiled, "dropped", dropped, "last_id", last)
	}
	did := "nothing written (-apply to correct them)"
	if *apply {
		did = fmt.Sprintf("refiled %d file(s) and removed %d further release(s)", refiled, dropped)
	}
	writeStderrf("\n%d file(s) are stored under a release they are not (%d labelled bad), and %d further release(s) "+
		"name the wrong file (%d labelled bad); %s, in %s\n",
		files, filesBad, also, alsoBad, did, time.Since(start).Round(time.Second))
	return nil
}

// misfetched prints and returns the rows whose URL does name another release,
// with the fix for each, and counts those labelled bad.
func misfetched(kind string, rows []store.Misfetched) (wrong []store.Misfetched, fixes []store.VersionFix, bad int) {
	for i := range rows {
		m := &rows[i]
		served := pkgparse.ServedVersion(m.URL, m.Name, m.Version, m.FetchedAt)
		if served == m.Version {
			continue
		}
		fetched := ""
		if m.FetchedAt != nil {
			fetched = m.FetchedAt.UTC().Format(time.DateOnly)
		}
		if m.Label == "bad" {
			bad++
		}
		writeStdoutf("%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			kind, m.ID, m.SHA256, m.Name, m.Version, served, m.Label, m.LabelSource, fetched, m.URL)
		wrong = append(wrong, *m)
		fixes = append(fixes, store.VersionFix{ID: m.ID, From: m.Version, To: served})
	}
	return wrong, fixes, bad
}

// settleVersion files a sample under the release its download URL names when
// the claimed one contradicts it. The sidecar keeps the claim as it was made.
func settleVersion(s *hopper.Sample) {
	served := pkgparse.ServedVersion(s.URL, s.PURLBase, s.Version, s.FetchedAt)
	if served == s.Version {
		return
	}
	slog.Warn("claimed version is not the one downloaded; filing under the one downloaded",
		"sha256", s.SHA256, "purl", s.PURLBase, "claimed", s.Version, "served", served, "url", s.URL, "feed", s.Feed)
	s.Version = served
}
