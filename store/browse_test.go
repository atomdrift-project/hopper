package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"
)

// TestBrowse files the archive fixture under a release, as the walker and a
// worker would, and reads it back the way a frontend shows it.
func TestBrowse(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	r := archive()
	pkg, script := digestOf("package bytes"), digestOf("script bytes")
	mtime := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)
	ingest(ctx, t, st, QueueNew, Arrival{
		SHA256: pkg, Size: 4000, Path: "good/npm/evil-1.0.0.tgz", Source: "walk", Feed: "npmjs.org",
		Name: "pkg:npm/evil", Version: "1.0.0", URL: "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz", Mtime: &mtime,
		Provenance: []byte(`{"artifact":{"filename":"evil-1.0.0.tgz"},"registry":{"record":{"title":"Evil","description":"does things","downloads_total":1234,"published_at":1695686316}}}`),
	})
	r.write(ctx, t, st)

	s, err := st.Sample(ctx, pkg)
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "pkg:npm/evil" || s.Version != "1.0.0" || s.Type != "npm" || s.Size != 4000 {
		t.Errorf("identity %q %q %q %d", s.Name, s.Version, s.Type, s.Size)
	}
	if s.Location == nil || s.Location.Path != "good/npm/evil-1.0.0.tgz" || s.Location.Feed != "npmjs.org" ||
		s.Location.Mtime == nil || !s.Location.Mtime.Equal(mtime) {
		t.Errorf("location %+v", s.Location)
	}
	if s.Scan == nil || s.Scan.Ruleset != "r1" || s.Scan.Engine != "3.0.0" || !s.Scan.Flagged {
		t.Errorf("scan %+v, want the fixture's, flagged for triage", s.Scan)
	}
	atom := s.Opinions["atomscan"]
	if atom.Class != "hostile" || atom.FiresAt == nil || *atom.FiresAt != 12 || !bytes.Contains(atom.Summary, []byte("fetches and runs")) {
		t.Errorf("atomscan %+v %s", atom, atom.Summary)
	}
	if ml := s.Opinions["ml"]; ml.Class != "benign" || !bytes.Contains(ml.Summary, []byte(`"prob"`)) {
		t.Errorf("ml %+v %s", ml, ml.Summary)
	}
	if s.Opinions["floor"].Class != "hostile" || len(s.Opinions) != 3 {
		t.Errorf("opinions %v, want atomscan, floor and ml", s.Opinions)
	}
	if !bytes.Contains(s.Provenance, []byte("evil-1.0.0.tgz")) {
		t.Errorf("provenance %s", s.Provenance)
	}
	if _, err := st.Sample(ctx, digestOf("never seen")); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown bytes: %v, want ErrNotFound", err)
	}

	members, truncated, err := st.Members(ctx, s.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if truncated || len(members) != 1 || !bytes.Equal(members[0].SHA256, script) || members[0].Path != "package/install.js" ||
		members[0].Depth != 1 || members[0].Parent != s.ID || members[0].Type != "javascript" {
		t.Fatalf("members %+v truncated %v", members, truncated)
	}
	reports, err := st.Reports(ctx, []int64{s.ID, members[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	if string(reports[s.ID]) != r.reports[0] || string(reports[members[0].ID]) != r.reports[1] {
		t.Errorf("reports %q and %q, want each as uploaded", reports[s.ID], reports[members[0].ID])
	}

	parents, err := st.Parents(ctx, script, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(parents) != 1 || parents[0].ID != s.ID || parents[0].Path != "package/install.js" || parents[0].Class != "hostile" ||
		parents[0].Filename != "evil-1.0.0.tgz" || parents[0].ScannedAt.IsZero() || parents[0].Location == nil {
		t.Errorf("parents %+v", parents)
	}

	rows, err := st.Feed(ctx, &FeedQuery{TopLevel: true, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("feed %+v, want the package alone: its member was never scanned on its own", rows)
	}
	f := rows[0]
	if f.Name != "pkg:npm/evil" || f.Class != "hostile" || f.Filename != "evil-1.0.0.tgz" || f.Feed != "npmjs.org" ||
		f.RegistryTitle != "Evil" || f.RegistryDescription != "does things" || f.RegistryDownloads != 1234 ||
		!f.RegistryPublished.Equal(time.Unix(1695686316, 0)) ||
		f.MLProb == nil || *f.MLProb != 0.05 || len(f.Top) != 1 || f.Reason == "" || f.ScannedAt.IsZero() {
		t.Errorf("feed row %+v", f)
	}
	if got := EcosystemOf(f.Name, f.Type); got != "javascript" {
		t.Errorf("ecosystem %q, want javascript", got)
	}

	if err := st.FileReport(ctx, TriageReport{Type: "re", Provider: "test", Content: "it is bad", SHA256: pkg}); err != nil {
		t.Fatal(err)
	}
	rep, err := st.LatestReport(ctx, pkg, "re")
	if err != nil || rep.Content != "it is bad" || rep.Provider != "test" {
		t.Errorf("report %+v %v", rep, err)
	}
	if _, err := st.LatestReport(ctx, pkg, "llm"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no report of that type: %v, want ErrNotFound", err)
	}
}

// TestFeedFilters checks each of the feed's filters against files judged one
// by one.
func TestFeedFilters(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	judge(ctx, t, st, "hostile npm", "hostile", 3, nil, nil)
	judge(ctx, t, st, "benign npm", "benign", -1, nil, nil)
	judge(ctx, t, st, "suspicious exe", "suspicious", 400, nil, nil)
	judge(ctx, t, st, "member", "hostile", 5, nil, nil)
	judge(ctx, t, st, "holder", "hostile", 5, []string{"member"}, nil)
	release(ctx, t, st, "hostile npm", "pkg:npm/bad", "1.0.0", "")
	release(ctx, t, st, "benign npm", "pkg:npm/good", "2.0.0", "")
	if _, err := st.pool.Exec(ctx, `UPDATE samples SET file_type = 'pe' WHERE sha256 = $1`, digestOf("suspicious exe")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE samples SET label = 'good' WHERE sha256 = $1`, digestOf("benign npm")); err != nil {
		t.Fatal(err)
	}
	for name, url := range map[string]string{
		"suspicious exe": "https://mb-api.abuse.ch/api/v1/",
		"member":         "https://user@CDN.example.com:8443/x.js",
		"holder":         "not a url",
	} {
		if _, err := st.pool.Exec(ctx, `UPDATE samples SET url = $2 WHERE sha256 = $1`, digestOf(name), url); err != nil {
			t.Fatal(err)
		}
	}
	// URLhaus delivered the exe, and pointed at the npm package, whose bytes
	// come from npm.
	ingest(ctx, t, st, QueueNew, Arrival{SHA256: digestOf("suspicious exe"), Size: 100, Path: "pool/suspicious exe", Feed: "urlhaus"})
	if tag, err := st.pool.Exec(ctx, `UPDATE locations SET feed = 'urlhaus'
		WHERE sample_id = (SELECT id FROM samples WHERE sha256 = $1)`, digestOf("hostile npm")); err != nil || tag.RowsAffected() == 0 {
		t.Fatalf("tag a feed: %v (%d rows)", err, tag.RowsAffected())
	}
	// Set behind the writers' backs, so filed by the backfill's walk.
	if _, filed, err := st.FileFacets(ctx, 0, 100); err != nil || filed != 5 {
		t.Fatalf("file facets: %d filed, %v", filed, err)
	}
	cite := Sighting{Source: "feed", Operator: "feed", Subject: hexOf(digestOf("hostile npm")), Claim: "malicious", Basis: "reviewed"}
	if _, err := st.AddSightings(ctx, []Sighting{cite}); err != nil {
		t.Fatal(err)
	}

	names := func(q FeedQuery) []string {
		t.Helper()
		q.Limit = cmpOr(q.Limit, 100)
		rows, err := st.Feed(ctx, &q)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rows {
			for _, b := range []string{"hostile npm", "benign npm", "suspicious exe", "member", "holder"} {
				if bytes.Equal(r.SHA256, digestOf(b)) {
					out = append(out, b)
				}
			}
		}
		return out
	}
	all := []string{"holder", "member", "suspicious exe", "benign npm", "hostile npm"}
	hourAgo, inAnHour := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	traced := func(untraced ...string) FeedQuery { return FeedQuery{Traceable: true, UntracedHosts: untraced} }
	for _, c := range []struct {
		name string
		q    FeedQuery
		want []string
	}{
		{"everything, newest first", FeedQuery{}, all},
		{"top level leaves the member out", FeedQuery{TopLevel: true}, []string{"holder", "suspicious exe", "benign npm", "hostile npm"}},
		{"by class", FeedQuery{TopLevel: true, Classes: []string{"hostile"}}, []string{"holder", "hostile npm"}},
		{"two classes", FeedQuery{Classes: []string{"benign", "suspicious"}}, []string{"suspicious exe", "benign npm"}},
		// judge files everything as type npm, so a file with no name is
		// javascript by its type.
		{"by ecosystem", FeedQuery{Facets: []string{"eco:javascript"}}, []string{"holder", "member", "benign npm", "hostile npm"}},
		{"by ecosystem of the file type", FeedQuery{Facets: []string{"eco:windows"}}, []string{"suspicious exe"}},
		{"by an ecosystem nothing has", FeedQuery{Facets: []string{"eco:nonsense"}}, nil},
		{"by the source a purl names", FeedQuery{Facets: []string{"source:npm"}}, []string{"benign npm", "hostile npm"}},
		{"by the source a feed names, of a file no purl names", FeedQuery{Facets: []string{"source:urlhaus"}}, []string{"suspicious exe"}},
		{"by the feed a sighting names", FeedQuery{Facets: []string{"feed:feed"}}, []string{"hostile npm"}},
		{"by ecosystem and source", FeedQuery{TopLevel: true, Facets: []string{"eco:javascript", "source:npm"}}, []string{"benign npm", "hostile npm"}},
		{"by source, a page past it", FeedQuery{Facets: []string{"source:urlhaus"}, Offset: 1}, nil},
		{"by name", FeedQuery{Name: "pkg:npm/bad"}, []string{"hostile npm"}},
		{"by release", FeedQuery{Name: "pkg:npm/good", Version: "2.0.0"}, []string{"benign npm"}},
		{"by names", FeedQuery{Names: []string{"pkg:npm/good", "pkg:npm/bad"}}, []string{"benign npm", "hostile npm"}},
		{"by digest", FeedQuery{Search: hexOf(digestOf("member"))}, []string{"member"}},
		{"by a substring of the path", FeedQuery{Search: "POOL/BENIGN"}, []string{"benign npm"}},
		{"cited", FeedQuery{Cited: true}, []string{"hostile npm"}},
		{"by label", FeedQuery{Label: "good"}, []string{"benign npm"}},
		{"by a label nothing holds", FeedQuery{Label: "dual-use"}, nil},
		{"by a label the enum lacks", FeedQuery{Label: "nonsense"}, nil},
		{"a page", FeedQuery{TopLevel: true, Limit: 2, Offset: 1}, []string{"suspicious exe", "benign npm"}},
		{"a window that has nothing", FeedQuery{Until: time.Now().Add(-time.Hour)}, nil},
		{"a window that has everything", FeedQuery{Since: hourAgo, Until: inAnHour}, all},
		{"traceable: a package or any URL", traced(), all},
		{"traceable: not a URL on a malware site", traced("abuse.ch"), []string{"holder", "member", "benign npm", "hostile npm"}},
		{"traceable: under an untraced host, past user and port", traced("example.com"), []string{"holder", "suspicious exe", "benign npm", "hostile npm"}},
		{"traceable: a suffix that is not a subdomain", traced("ample.com", "buse.ch"), all},
	} {
		if got := names(c.q); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}

	// The fixtures arrived within the hour; Facets dates a file by when it did.
	got, err := st.Facets(ctx, hourAgo, 1)
	if err != nil {
		t.Fatal(err)
	}
	if want := (FacetNames{
		Ecosystems: []string{"javascript", "windows"}, Sources: []string{"npm", "urlhaus"}, Feeds: []string{"feed"},
	}); !reflect.DeepEqual(got, want) {
		t.Errorf("facets %+v, want %+v", got, want)
	}
	// Two files are npm packages; the rest are one each.
	if got, err := st.Facets(ctx, hourAgo, 2); err != nil ||
		!reflect.DeepEqual(got, FacetNames{Ecosystems: []string{"javascript"}, Sources: []string{"npm"}}) {
		t.Errorf("facets with 2 files: %+v %v, want javascript and npm", got, err)
	}
	if got, err := st.Facets(ctx, hourAgo, 100); err != nil || !reflect.DeepEqual(got, FacetNames{}) {
		t.Errorf("facets with 100 files: %+v %v, want none", got, err)
	}
	if got, err := st.Facets(ctx, inAnHour, 1); err != nil || !reflect.DeepEqual(got, FacetNames{}) {
		t.Errorf("facets of files arrived since: %+v %v, want none", got, err)
	}

	named, err := st.Named(ctx, []string{"pkg:npm/bad", "pkg:npm/nothing"})
	if err != nil || !slices.Equal(named, []string{"pkg:npm/bad"}) {
		t.Errorf("named %q %v", named, err)
	}
	n, maxID, err := st.Count(ctx, 0)
	if err != nil || n != 5 || maxID == 0 {
		t.Errorf("count %d, max id %d, %v", n, maxID, err)
	}
	if more, top, err := st.Count(ctx, maxID); err != nil || more != 0 || top != maxID {
		t.Errorf("count after the top: %d, %d, %v", more, top, err)
	}
}

// TestFeedReviewed files a reviewed file under the class its review settled,
// not atomscan's; a pool's label or a best guess moves nothing.
func TestFeedReviewed(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	for _, f := range []struct{ bytes, class, label, source string }{
		{"cleared", "hostile", "good", "triage"},
		{"convicted", "benign", "bad", "triage/batch-1"},
		{"pooled", "hostile", "good", "harvest"},
		{"guessed", "hostile", "good", "triage/pool-review/best_guess"},
		{"dual", "suspicious", "dual-use", "triage"},
		{"flagged", "hostile", "", ""},
	} {
		judge(ctx, t, st, f.bytes, f.class, map[string]int{"benign": -1, "suspicious": 400, "hostile": 3}[f.class], nil, nil)
		if f.label == "" {
			continue
		}
		if _, err := st.pool.Exec(ctx, `UPDATE samples SET label = $2, label_source = $3 WHERE sha256 = $1`,
			digestOf(f.bytes), f.label, f.source); err != nil {
			t.Fatal(err)
		}
	}
	all := []string{"cleared", "convicted", "pooled", "guessed", "dual", "flagged"}
	feed := func(q FeedQuery) (names []string, reviewed map[string]string) {
		t.Helper()
		q.Limit = cmpOr(q.Limit, 100)
		rows, err := st.Feed(ctx, &q)
		if err != nil {
			t.Fatal(err)
		}
		reviewed = map[string]string{}
		for _, r := range rows {
			for _, b := range all {
				if bytes.Equal(r.SHA256, digestOf(b)) {
					names = append(names, b)
					if r.Reviewed != "" {
						reviewed[b] = r.Reviewed
					}
				}
			}
		}
		return names, reviewed
	}
	for _, c := range []struct {
		name string
		q    FeedQuery
		want []string
	}{
		{"hostile", FeedQuery{Classes: []string{"hostile"}}, []string{"flagged", "guessed", "pooled", "convicted"}},
		{"benign", FeedQuery{Classes: []string{"benign"}}, []string{"cleared"}},
		{"suspicious keeps dual-use at atomscan's class", FeedQuery{Classes: []string{"suspicious"}}, []string{"dual"}},
		{"not benign", FeedQuery{Classes: []string{"suspicious", "hostile"}}, []string{"flagged", "dual", "guessed", "pooled", "convicted"}},
		{"every class", FeedQuery{Classes: []string{"benign", "suspicious", "hostile"}}, []string{"flagged", "dual", "guessed", "pooled", "convicted", "cleared"}},
		{"any", FeedQuery{}, []string{"flagged", "dual", "guessed", "pooled", "convicted", "cleared"}},
		{"hostile, labelled bad", FeedQuery{Classes: []string{"hostile"}, Label: "bad"}, []string{"convicted"}},
		{"hostile, labelled good", FeedQuery{Classes: []string{"hostile"}, Label: "good"}, []string{"guessed", "pooled"}},
		{"hostile, a page across both halves", FeedQuery{Classes: []string{"hostile"}, Limit: 2, Offset: 2}, []string{"pooled", "convicted"}},
		{"hostile, a page in the first half", FeedQuery{Classes: []string{"hostile"}, Limit: 1, Offset: 1}, []string{"guessed"}},
	} {
		if got, _ := feed(c.q); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if _, got := feed(FeedQuery{}); !reflect.DeepEqual(got, map[string]string{"cleared": "good", "convicted": "bad", "dual": "dual-use"}) {
		t.Errorf("reviewed %v", got)
	}
}

// TestFeedClaims finds a file by the identity it claims, inside its archive.
func TestFeedClaims(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	r := archive()
	r.files[1]["ident"] = json.RawMessage(`{"name":{"value":"installer"},"signer":{"organization":"Evil Corp"},
		"organization":{"value":"Evil Corp"},"project":{"value":"Installer"}}`)
	r.write(ctx, t, st)
	rows, err := st.Feed(ctx, &FeedQuery{ClaimSigner: "Evil Corp", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !bytes.Equal(rows[0].SHA256, digestOf("script bytes")) {
		t.Fatalf("feed by signer %+v, want the member that claims it", rows)
	}
	if rows[0].Organization != "" || rows[0].Project != "" {
		t.Errorf("identity unasked = %q, %q; want none", rows[0].Organization, rows[0].Project)
	}
	rows, err = st.Feed(ctx, &FeedQuery{ClaimSigner: "Evil Corp", Limit: 10, Identity: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Organization != "Evil Corp" || rows[0].Project != "Installer" {
		t.Errorf("identity = %+v; want Evil Corp, Installer", rows)
	}
	s, err := st.Sample(ctx, digestOf("script bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if s.Scan != nil || !bytes.Contains(s.Ident, []byte("Evil Corp")) {
		t.Errorf("member: scan %+v ident %s, want no scan of its own and its claim", s.Scan, s.Ident)
	}
}

func cmpOr(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}
