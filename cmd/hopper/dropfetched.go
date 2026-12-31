package main

// drop-fetched removes the pages a scan fetched from one site and uploaded,
// along with the members only they list: the cleanup for a fetch loop (see
// store.Store.FetchedPages for what it keeps). Scan uploads a fetch to
// <pool>/scan/sha/<domain>/, so the command walks that directory in each
// unreviewed pool; a reviewed file is labelled, and kept.
//
// Run it only once the loop has stopped: what it drops while the loop runs
// comes straight back. The default is a look; nothing is removed without
// -apply. The paths of the dropped bytes are written to -paths either way.
// With -data, the command runs where the corpus is and removes each page's
// file once the batch that dropped its rows has committed; without it, the
// files are left for removal by hand. Remove them before hopper next walks
// the disk, or the walk learns them again.

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

// fetchedPools are the pools an unreviewed upload is stored in.
var fetchedPools = []string{uploadBucket, pendingPool, reviewPool, legacyUnknownPool}

func cmdDropFetched(ctx context.Context) error {
	f := flag.NewFlagSet("drop-fetched", flag.ExitOnError)
	dsn := f.String("db", "", "database connection string (default: $DATABASE_URL)")
	storeSchema := f.String("store", "verdict", "schema holding the verdict tables")
	domain := f.String("domain", "", "the site, as its upload directory names it (e.g. dropbox.com)")
	sinceRaw := f.String("since", "", "only pages created at or after this, RFC3339 or YYYY-MM-DD")
	fileTypesRaw := f.String("file-type", "", "comma-separated file types to drop (e.g. html); empty drops any file type")
	urlPrefixesRaw := f.String("url-prefix", "", "comma-separated URL prefixes to drop (e.g. https://github.com/); empty drops any URL under -domain")
	batch := f.Int("batch", 200, "stored paths per transaction (1–10000)")
	apply := f.Bool("apply", false, "drop the pages; default is a read-only look")
	dataDir := f.String("data", "", "corpus root; with -apply, remove the dropped pages' files under it (empty: leave them)")
	pathsFile := f.String("paths", "fetched-paths.txt", "append the stored paths of the pages found here, one per line")
	parseFlags(f, os.Args[2:])

	if *domain == "" || *domain == unknownDomain || *domain != strings.ToLower(*domain) ||
		strings.ContainsAny(*domain, "/ ") || strings.Trim(*domain, ".") != *domain {
		return fmt.Errorf("drop-fetched: -domain %q: want a lowercase domain such as dropbox.com", *domain)
	}
	since, err := time.Parse(time.RFC3339, *sinceRaw)
	if err != nil {
		if since, err = time.Parse(time.DateOnly, *sinceRaw); err != nil {
			return fmt.Errorf("drop-fetched: -since %q: want RFC3339 or YYYY-MM-DD", *sinceRaw)
		}
	}
	if *batch < 1 || *batch > 10000 {
		return errors.New("drop-fetched: -batch must be 1–10000")
	}
	filter, err := parseFetchedFilter(*fileTypesRaw, *urlPrefixesRaw)
	if err != nil {
		return err
	}
	d := fetchedDrop{since: since, filter: filter, limit: *batch, apply: *apply}
	if *apply && *dataDir != "" {
		// A Root keeps every removal inside the corpus, whatever path the
		// catalog holds.
		if d.root, err = os.OpenRoot(*dataDir); err != nil {
			return fmt.Errorf("drop-fetched: -data: %w", err)
		}
		defer d.root.Close() //nolint:errcheck // Read-only handle on a directory.
	}
	out, err := os.OpenFile(*pathsFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	d.w = bufio.NewWriter(out)

	st, pool, err := openExistingStore(ctx, databaseDSN(*dsn), *storeSchema)
	if err != nil {
		_ = out.Close() //nolint:errcheck // Preserve the original error.
		return err
	}
	defer pool.Close()
	d.st = st

	for _, p := range fetchedPools {
		if err = d.walk(ctx, p+"/scan/"+digestTier+"/"+*domain+"/"); err != nil {
			break
		}
	}
	if ferr := d.w.Flush(); err == nil {
		err = ferr
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	verb := "found"
	if *apply {
		verb = "dropped"
	}
	writeStdoutf("%s %d pages fetched from %s since %s and %d members only they list; kept %d; %d stored paths appended to %s\n",
		verb, d.pages, *domain, since.Format(time.RFC3339), d.members, d.kept, d.paths, *pathsFile)
	if d.root != nil {
		writeStdoutf("removed %d files under %s; %d already gone; %d could not be removed (see the log)\n",
			d.removed, *dataDir, d.missing, d.failed)
	}
	return err
}

// parseFetchedFilter parses and validates -file-type and -url-prefix flags.
func parseFetchedFilter(fileTypesRaw, urlPrefixesRaw string) (store.FetchedFilter, error) {
	var filter store.FetchedFilter
	if fileTypesRaw != "" {
		filter.FileTypes = splitList(strings.ToLower(fileTypesRaw))
		if len(filter.FileTypes) == 0 {
			return store.FetchedFilter{}, fmt.Errorf("drop-fetched: -file-type %q: want comma-separated file types such as html", fileTypesRaw)
		}
	}
	if urlPrefixesRaw != "" {
		for _, p := range splitList(urlPrefixesRaw) {
			u, err := url.Parse(p)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return store.FetchedFilter{}, fmt.Errorf("drop-fetched: -url-prefix %q: want http:// or https:// prefix with a host", p)
			}
			filter.URLPrefixes = append(filter.URLPrefixes, p)
		}
		if len(filter.URLPrefixes) == 0 {
			return store.FetchedFilter{}, fmt.Errorf("drop-fetched: -url-prefix %q: want comma-separated http(s):// prefixes", urlPrefixesRaw)
		}
	}
	return filter, nil
}

// fetchedDrop is one run of drop-fetched: what it was asked, and what it
// has done so far.
type fetchedDrop struct {
	since time.Time
	st    *store.Store
	// root is the corpus, when the run removes the dropped files; nil leaves
	// them.
	root   *os.Root
	w      *bufio.Writer
	filter store.FetchedFilter
	limit  int
	apply  bool

	pages, members, kept, paths int
	removed, missing, failed    int
}

// walk visits the stored paths under prefix in batches, in path order,
// writing each batch's paths to w and removing their files under root. It
// stops when a window comes back empty.
func (d *fetchedDrop) walk(ctx context.Context, prefix string) error {
	after := ""
	for {
		b, err := d.st.FetchedPages(ctx, prefix, d.since, d.filter, after, d.limit, d.apply)
		if err != nil {
			return err
		}
		if b.Last == "" {
			return nil
		}
		for _, p := range b.Paths {
			if _, err := d.w.WriteString(p + "\n"); err != nil {
				return err
			}
		}
		if d.root != nil {
			d.remove(b.Paths)
		}
		d.pages += len(b.Pages)
		d.members += len(b.Members)
		d.kept += b.Kept
		d.paths += len(b.Paths)
		slog.Log(ctx, levelNotice, "fetched pages", "prefix", prefix, "pages", len(b.Pages), "members", len(b.Members),
			"kept", b.Kept, "paths", len(b.Paths), "total_pages", d.pages, "removed", d.removed, "last", b.Last, "apply", d.apply)
		after = b.Last
	}
}

// remove removes the files at paths under root, and each one's directory
// once it is empty: an upload's directory is named for its digest and holds
// only it. A file already gone is counted, not an error; one that cannot be
// removed is logged and left, its path kept in the -paths file.
func (d *fetchedDrop) remove(paths []string) {
	for _, p := range paths {
		err := d.root.Remove(p)
		switch {
		case err == nil:
			d.removed++
			_ = d.root.Remove(path.Dir(p)) //nolint:errcheck // Fails, and is meant to, while the directory holds anything.
		case errors.Is(err, os.ErrNotExist):
			d.missing++
		default:
			d.failed++
			slog.Warn("drop-fetched: file not removed", "path", p, "error", err)
		}
	}
}
