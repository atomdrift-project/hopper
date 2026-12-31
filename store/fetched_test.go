package store

import (
	"slices"
	"testing"
	"time"
)

func TestFetchedPages(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	const dir = "pending/scan/sha/dropbox.com/"
	// page is a page scan fetched from Dropbox an hour ago, stored in pending.
	page := func(bytes string) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) {
			f.created = hour
			f.path = dir + bytes
			f.provenance = `{"fetch": {"url": "https://www.dropbox.com/s/x", "collector": "scan+w1"}}`
		})
	}
	// member is a script carved out of a page: no file of its own.
	member := func(bytes string) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) { f.created = -1 }) // world gives it no path
	}
	world(ctx, t, st,
		page("loop"),
		page("loop again"),
		with(page("flagged"), func(f *fixture) { f.atomscan = "hostile" }),
		with(page("old"), func(f *fixture) { f.created = 72 * hour }),
		with(page("collected"), func(f *fixture) {
			f.provenance = `{"fetch": {"url": "https://www.dropbox.com/s/x", "collector": "forager"}}`
		}),
		page("sighted"),
		page("reported"),
		page("listed"),
		with(page("elsewhere"), func(f *fixture) { f.path = "pending/scan/sha/dropbox.com.au/elsewhere" }),
		with(page("arrived"), func(f *fixture) { f.path = "incoming/scan/sha/dropbox.com/arrived" }),
		base("site", "unknown"),
		member("own"), member("own again"), member("shared"), member("widely shared"),
		with(member("filed"), func(f *fixture) { f.path = "pool/filed" }),
		member("labelled"),
		member("holder"),
		member("held"),
	)
	if _, err := st.pool.Exec(ctx, `UPDATE samples SET url = 'https://www.dropbox.com/s/x'
		WHERE provenance->'fetch'->>'url' IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE samples SET label = 'good' WHERE sha256 = $1`, digestOf("labelled")); err != nil {
		t.Fatal(err)
	}
	place(ctx, t, st, digestOf("loop"), "incoming/scan/sha/dropbox.com/loop")
	list(ctx, t, st, "loop", "own", "shared", "widely shared", "filed", "labelled", "holder")
	list(ctx, t, st, "loop again", "own again", "shared")
	list(ctx, t, st, "site", "widely shared", "listed")
	list(ctx, t, st, "holder", "held")
	if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject) VALUES ('feed', $1)`, hexOf(digestOf("sighted"))); err != nil {
		t.Fatal(err)
	}
	report(ctx, t, st, "reported", "llm", hour)
	since := time.Now().Add(-24 * hour)
	pages := idsOf(ctx, t, st, "loop", "loop again")
	members := idsOf(ctx, t, st, "own", "own again", "shared")
	// flagged, old, collected, sighted, reported, listed
	const kept = 6

	t.Run("a prefix must name a directory", func(t *testing.T) {
		for _, prefix := range []string{"", "/", "pending/scan/sha/dropbox.com"} {
			if _, err := st.FetchedPages(ctx, prefix, since, FetchedFilter{}, "", 10, false); err == nil {
				t.Errorf("prefix %q accepted", prefix)
			}
		}
	})

	t.Run("a look drops nothing", func(t *testing.T) {
		b, err := st.FetchedPages(ctx, dir, since, FetchedFilter{}, "", 100, false)
		wantPaths := []string{"incoming/scan/sha/dropbox.com/loop", dir + "loop", dir + "loop again"}
		if err != nil || !slices.Equal(b.Pages, pages) || !slices.Equal(b.Members, members) ||
			b.Kept != kept || !slices.Equal(b.Paths, wantPaths) || b.Last != dir+"sighted" {
			t.Fatalf("look %+v, %v; want pages %v, members %v, %d kept, paths %q", b, err, pages, members, kept, wantPaths)
		}
		if n := count(ctx, t, st, `SELECT count(*) FROM samples WHERE id = ANY($1)`, slices.Concat(pages, members)); n != 5 {
			t.Errorf("%d of 5 samples left after a look", n)
		}
		if b, err := st.FetchedPages(ctx, dir, since, FetchedFilter{}, b.Last, 100, false); err != nil || b.Last != "" || len(b.Pages) != 0 {
			t.Errorf("past the end %+v, %v; want an empty window", b, err)
		}
	})

	t.Run("batches walk the paths in order", func(t *testing.T) {
		var got []int64
		after, windows := "", 0
		for {
			b, err := st.FetchedPages(ctx, dir, since, FetchedFilter{}, after, 1, false)
			if err != nil {
				t.Fatal(err)
			}
			if b.Last == "" {
				break
			}
			if b.Last <= after {
				t.Fatalf("window went from %q back to %q", after, b.Last)
			}
			got = append(got, b.Pages...)
			after = b.Last
			windows++
		}
		slices.Sort(got)
		if !slices.Equal(got, pages) || windows != len(pages)+kept {
			t.Errorf("pages %v in %d windows, want %v in %d", got, windows, pages, len(pages)+kept)
		}
	})

	t.Run("a drop removes every row of the pages and their members and nothing else", func(t *testing.T) {
		before := count(ctx, t, st, `SELECT count(*) FROM samples`)
		b, err := st.FetchedPages(ctx, dir, since, FetchedFilter{}, "", 100, true)
		if err != nil || !slices.Equal(b.Pages, pages) || !slices.Equal(b.Members, members) || len(b.Paths) != 3 {
			t.Fatalf("drop %+v, %v", b, err)
		}
		if after := count(ctx, t, st, `SELECT count(*) FROM samples`); after != before-5 {
			t.Errorf("%d samples after the drop, want %d", after, before-5)
		}
		gone := slices.Concat(pages, members)
		for _, table := range append(slices.Clone(sampleTables), "locations") {
			if n := count(ctx, t, st, `SELECT count(*) FROM `+table+` WHERE sample_id = ANY($1)`, gone); n != 0 {
				t.Errorf("%d %s rows left for the dropped", n, table)
			}
		}
		if n := count(ctx, t, st, `SELECT count(*) FROM contents WHERE parent_id = ANY($1)`, gone); n != 0 {
			t.Errorf("%d contents rows left for the dropped", n)
		}
		if b, err := st.FetchedPages(ctx, dir, since, FetchedFilter{}, "", 100, true); err != nil || len(b.Pages) != 0 || b.Kept != kept {
			t.Errorf("second drop %+v, %v; want nothing left but the %d kept", b, err, kept)
		}
		stay := idsOf(ctx, t, st, "widely shared", "filed", "labelled", "holder", "held", "elsewhere", "arrived")
		if n := count(ctx, t, st, `SELECT count(*) FROM samples WHERE id = ANY($1)`, stay); n != int64(len(stay)) {
			t.Errorf("%d of the %d samples outside the rules left", n, len(stay))
		}
		if n := count(ctx, t, st, `SELECT count(*) FROM contents WHERE parent_id = ANY($1)`, idsOf(ctx, t, st, "site", "holder")); n != 2 {
			t.Errorf("%d member lists left, want both", n)
		}
	})

	t.Run("each pool is a directory of its own", func(t *testing.T) {
		b, err := st.FetchedPages(ctx, "incoming/scan/sha/dropbox.com/", since, FetchedFilter{}, "", 100, false)
		if err != nil || !slices.Equal(b.Pages, idsOf(ctx, t, st, "arrived")) {
			t.Errorf("incoming %+v, %v; want only arrived", b, err)
		}
	})
}

func TestFetchedPagesFilter(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	const dir = "pending/scan/sha/github.com/"
	entry := func(name, fileType, rawURL string) *fixture {
		return with(base(name, "unknown"), func(f *fixture) {
			f.created = hour
			f.path = dir + name
			f.fileType = fileType
			f.provenance = `{"fetch": {"url": "` + rawURL + `", "collector": "scan+w1"}}`
		})
	}
	world(ctx, t, st,
		entry("gh-html", "html", "https://github.com/legeling/PromptHub/releases/tag/v0.7.3"),
		entry("gh-http-html", "html", "http://github.com/xtermjs/xterm.js"),
		entry("gh-shell", "shell", "https://github.com/o/r/raw/main/install.sh"),
		entry("gist-html", "html", "https://gist.github.com/attacker/deadbeef"),
		entry("gist-js", "javascript", "https://gist.github.com/attacker/deadbeef/raw/c2.js"),
		entry("api-json", "unknown", "https://api.github.com/repos/o/r/releases/latest"),
		entry("codeload-tgz", "tar.gz", "https://codeload.github.com/o/r/tar.gz/refs/tags/v1.0"),
	)
	if _, err := st.pool.Exec(ctx, `UPDATE samples SET url = provenance->'fetch'->>'url'
		WHERE provenance->'fetch'->>'url' IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	since := time.Now().Add(-24 * hour)
	for _, bad := range []FetchedFilter{
		{FileTypes: []string{""}},
		{URLPrefixes: []string{""}},
		{URLPrefixes: []string{"https://github.com/", ""}},
	} {
		if _, err := st.FetchedPages(ctx, dir, since, bad, "", 10, false); err == nil {
			t.Errorf("empty entry in filter %+v accepted", bad)
		}
	}
	wantHTML := idsOf(ctx, t, st, "gh-html", "gh-http-html")
	wantAPI := idsOf(ctx, t, st, "api-json")
	stay := idsOf(ctx, t, st, "gh-shell", "gist-html", "gist-js", "codeload-tgz")

	// Narrowing to github.com HTML drops only the github.com HTML pages, leaving
	// gist.github.com (both HTML and JS), api.github.com, codeload tarballs, and
	// github.com shell scripts untouched.
	htmlFilter := FetchedFilter{
		FileTypes:   []string{"html"},
		URLPrefixes: []string{"https://github.com/", "http://github.com/"},
	}
	b, err := st.FetchedPages(ctx, dir, since, htmlFilter, "", 100, true)
	if err != nil || !slices.Equal(b.Pages, wantHTML) || b.Kept != 5 {
		t.Fatalf("html filter drop %+v, %v; want pages %v, 5 kept", b, err, wantHTML)
	}

	// Narrowing to api.github.com/repos/ unknown JSON drops only the API metadata
	// response, still keeping gists, shell scripts, and tarballs.
	apiFilter := FetchedFilter{
		FileTypes:   []string{"unknown"},
		URLPrefixes: []string{"https://api.github.com/repos/"},
	}
	b, err = st.FetchedPages(ctx, dir, since, apiFilter, "", 100, true)
	if err != nil || !slices.Equal(b.Pages, wantAPI) || b.Kept != 4 {
		t.Fatalf("api filter drop %+v, %v; want pages %v, 4 kept", b, err, wantAPI)
	}

	if n := count(ctx, t, st, `SELECT count(*) FROM samples WHERE id = ANY($1)`, stay); n != int64(len(stay)) {
		t.Errorf("%d of %d preserved samples remain (expected gist, shell, and tar.gz to survive)", n, len(stay))
	}
}
