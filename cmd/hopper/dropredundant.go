package main

// drop-redundant removes review/ copies of files that already sit where they
// belong: in their label's pool (good/, bad/, …) or, for a file still
// unknown, in pending/ or incoming/, where promoter reads. A ruling moves only
// a file's most recently seen copy, so a review copy outlives the ruling made
// through another copy, and the review queue, which serves only unknown files,
// never sees it again. store.Store.ReviewCopies says which copy makes each one
// redundant; a review copy with no such keeper is the one to keep, and stays.
//
// The default is a look: it counts, by label, the copies it would drop and
// those it keeps. -apply drops them, under -data, which must be the corpus
// root hopper load serves (its move locks live there). Each drop confirms the
// keeper holds the same bytes before removing anything (hopper.DropLocation).

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/atomdrift-project/hopper"
)

func cmdDropRedundant(ctx context.Context) error {
	f := flag.NewFlagSet("drop-redundant", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string (default: $DATABASE_URL)")
	storeSchema := f.String("store", "verdict", "schema holding the verdict tables")
	dataDir := f.String("data", "", "corpus root, as hopper load serves it; required with -apply")
	apply := f.Bool("apply", false, "drop the redundant copies; default is a read-only look")
	batch := f.Int("batch", 500, "review copies read per page (1–10000)")
	after := f.String("after", "", "resume after this review/ path")
	parseFlags(f, os.Args[2:])

	if *batch < 1 || *batch > 10000 {
		return errors.New("drop-redundant: -batch must be 1–10000")
	}
	if *apply && *dataDir == "" {
		return errors.New("drop-redundant: -apply needs -data, the corpus root")
	}
	st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *storeSchema)
	if err != nil {
		return err
	}
	defer pool.Close()
	cat := storeCatalog{st}

	redundant := map[string]int{} // by label
	kept := map[string]int{}      // by label: no keeper
	var dropped, failed int
	var freed int64
	last := *after
	for {
		page, err := st.ReviewCopies(ctx, last, *batch)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			break
		}
		for _, c := range page {
			if c.Keep == "" {
				kept[c.Label]++
				continue
			}
			redundant[c.Label]++
			if !*apply {
				continue
			}
			res, err := hopper.DropLocation(ctx, cat, hopper.DropLocationOptions{
				DataRoot: *dataDir, SHA256: c.SHA256, Path: c.Path, Keep: c.Keep,
			})
			if err != nil {
				failed++
				slog.WarnContext(ctx, "drop-redundant: copy kept", "path", c.Path, "keep", c.Keep, "sha256", c.SHA256, "error", err)
				continue
			}
			dropped++
			freed += res.BytesFreed
		}
		last = page[len(page)-1].Path
		slog.Log(ctx, levelNotice, "drop-redundant progress", "last", last, "redundant", total(redundant),
			"kept", total(kept), "dropped", dropped, "failed", failed, "bytes_freed", freed, "apply", *apply)
	}

	writeStdoutf("review copies with a keeper (redundant): %d %s\n", total(redundant), byLabel(redundant))
	writeStdoutf("review copies without one (kept):        %d %s\n", total(kept), byLabel(kept))
	if *apply {
		writeStdoutf("dropped %d, freeing %d bytes; %d failed and were kept (see the log)\n", dropped, freed, failed)
	}
	if failed > 0 {
		return fmt.Errorf("drop-redundant: %d copies could not be dropped", failed)
	}
	return nil
}

func total(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

// byLabel renders counts by label, in label order: "(bad 3, good 12)".
func byLabel(m map[string]int) string {
	parts := make([]string, 0, len(m))
	for _, l := range slices.Sorted(maps.Keys(m)) {
		parts = append(parts, fmt.Sprintf("%s %d", l, m[l]))
	}
	return "(" + strings.Join(parts, ", ") + ")"
}
