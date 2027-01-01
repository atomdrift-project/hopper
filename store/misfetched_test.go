package store

import (
	"encoding/hex"
	"slices"
	"testing"
)

// Files and further releases whose URL spells another version are found; the
// ones it agrees with, and packages whose URLs state no version, are not.
func TestMisfetched(t *testing.T) {
	st, ctx := open(t), t.Context()
	const (
		npm = "pkg:npm/%40ornikar/repo-config"
		tgz = "https://registry.npmmirror.com/@ornikar/repo-config/-/repo-config-"
		vsx = "https://open-vsx.org/api/checkmarx/ast-results/2.68.0/file/checkmarx.ast-results-2.68.0.vsix"
	)
	ingest(ctx, t, st, QueueNew,
		Arrival{SHA256: digestOf("wrong npm"), Size: 100, Name: npm, Version: "15.3.1", URL: tgz + "15.3.13.tgz", Path: "bad/a.tgz", Label: "bad", LabelSource: "harvest"},
		Arrival{SHA256: digestOf("right npm"), Size: 100, Name: npm, Version: "15.3.2", URL: tgz + "15.3.2.tgz", Path: "bad/b.tgz"},
		Arrival{SHA256: digestOf("wrong wheel"), Size: 100, Name: "pkg:pypi/ufish", Version: "0.1.3", URL: "https://files.pythonhosted.org/packages/0d/ufish-0.1.1-py3-none-any.whl", Path: "bad/c.whl"},
		Arrival{SHA256: digestOf("right sdist"), Size: 100, Name: "pkg:pypi/ufish", Version: "0.1.1", URL: "https://files.pythonhosted.org/packages/0d/ufish-0.1.1.tar.gz", Path: "bad/d.tar.gz"},
		Arrival{SHA256: digestOf("wrong vsix"), Size: 100, Name: "pkg:vscode-extension/checkmarx/ast-results?repository_url=https:%2F%2Fopen-vsx.org", Version: "2.53.0", URL: vsx, Path: "bad/e.vsix"},
		Arrival{SHA256: digestOf("no url"), Size: 100, Name: npm, Version: "1.0.0", Path: "bad/f.tgz"},
		Arrival{SHA256: digestOf("other store"), Size: 100, Name: "pkg:gem/rake", Version: "1.0.0", URL: "https://rubygems.org/gems/rake-2.0.0.gem", Path: "bad/g.gem"},
	)
	sidecar := []byte(`{"package":{"purl":"` + npm + `@1"}}`)
	for _, v := range []string{"15.3.4", "15.3.2"} { // the second is the file's own, and adds nothing
		if err := st.AddRelease(ctx, digestOf("right npm"), sidecar, npm, v); err != nil {
			t.Fatal(err)
		}
	}
	// Right beside a wrong release of its own: only that one is wrong.
	if err := st.AddRelease(ctx, digestOf("wrong npm"), sidecar, npm, "15.3.13"); err != nil {
		t.Fatal(err)
	}

	show := func(rows []Misfetched) []string {
		var got []string
		for _, m := range rows {
			got = append(got, m.SHA256+" "+m.Version+" "+m.Label)
		}
		slices.Sort(got)
		return got
	}
	want := func(rows ...string) []string { slices.Sort(rows); return rows }
	digest := func(s string) string { return hex.EncodeToString(digestOf(s)) }

	// Two ids a page, to the end.
	var files []Misfetched
	for after := int64(0); ; {
		page, next, err := st.MisfetchedFiles(ctx, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, page...)
		if next == after {
			break
		}
		after = next
	}
	if got, want := show(files), want(digest("wrong npm")+" 15.3.1 bad", digest("wrong wheel")+" 0.1.3 unknown", digest("wrong vsix")+" 2.53.0 unknown"); !slices.Equal(got, want) {
		t.Errorf("files %q, want %q", got, want)
	}
	releases, err := st.MisfetchedReleases(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := show(releases), want(digest("right npm")+" 15.3.4 unknown"); !slices.Equal(got, want) {
		t.Errorf("releases %q, want %q", got, want)
	}

	// Corrected, the file is found under its own release only, and no longer
	// under the one it was claimed as. Doing it again changes nothing.
	own := slices.DeleteFunc(files, func(m Misfetched) bool { return m.Version != "15.3.1" })
	fix := []VersionFix{{ID: own[0].ID, From: "15.3.1", To: "15.3.13"}}
	for _, want := range [][3]int64{{1, 1, 1}, {0, 0, 0}} { // refiled, its own repeated, the wrong further release
		refiled, err := st.SetVersions(ctx, fix)
		if err != nil {
			t.Fatal(err)
		}
		repeated, err := st.DropReleases(ctx, own)
		if err != nil {
			t.Fatal(err)
		}
		dropped, err := st.DropReleases(ctx, releases)
		if err != nil {
			t.Fatal(err)
		}
		if got := [3]int64{refiled, repeated, dropped}; got != want {
			t.Errorf("refiled, repeated, dropped = %v, want %v", got, want)
		}
	}
	var left int
	if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM sample_releases`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d further releases left (%v), want none", left, err)
	}
}
