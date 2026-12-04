package store

import (
	"slices"
	"testing"
)

func TestFacetsOf(t *testing.T) {
	for _, tt := range []struct {
		name, fileType string
		feeds, sighted []string
		want           []string
	}{
		{"", "", nil, nil, nil},
		{"pkg:npm/left-pad", "npm", []string{"npmjs.org"}, nil, []string{"eco:javascript", "source:npm"}},
		// A package's bytes come from its registry, and from a feed that is a
		// registry too; a feed that pointed at it is no source.
		{
			"pkg:vscode-extension/pub/ext?repository_url=https:%2F%2Fopen-vsx.org", "vsix",
			[]string{"open-vsx.org", "urlhaus"},
			nil,
			[]string{"eco:vscode", "source:openvsx"},
		},
		{
			"pkg:npm/evil", "npm",
			[]string{"aikido"},
			[]string{"aikido", "osv", "cyclotron:https://www.bleepingcomputer.com/feed/"},
			[]string{"eco:javascript", "feed:aikido", "feed:bleepingcomputer", "feed:osv", "source:npm"},
		},
		// A distro package's ecosystem and source are both its distro.
		{"pkg:rpm/fedora/curl", "rpm", nil, nil, []string{"eco:fedora", "source:fedora"}},
		{"pkg:apk/wolfi/curl", "apk", nil, nil, []string{"eco:wolfi", "source:wolfi"}},
		{"pkg:alpm/arch/curl", "", []string{"archlinux.org"}, nil, []string{"eco:arch", "source:arch"}},
		{"pkg:alpm/aur/yay", "", nil, nil, []string{"eco:arch", "source:aur"}},
		{"pkg:freebsd/curl", "", []string{"pkg.freebsd.org"}, nil, []string{"eco:freebsd", "source:freebsd"}},
		{"pkg:rpm/redhat/curl", "rpm", nil, nil, []string{"eco:linux", "source:redhat"}},
		{"pkg:apk/curl", "apk", nil, nil, []string{"eco:linux", "source:apk"}},
		// A file no package names comes from whatever delivered it.
		{
			"", "pe",
			[]string{"triage", "bad feed!", "linuxmint.com"},
			[]string{"triage", "bazaar"},
			[]string{"eco:windows", "feed:malwarebazaar", "feed:triage", "source:linuxmint", "source:triage"},
		},
	} {
		if got := facetsOf(tt.name, tt.fileType, tt.feeds, tt.sighted); !slices.Equal(got, tt.want) {
			t.Errorf("facetsOf(%q, %q, %q, %q) = %q, want %q", tt.name, tt.fileType, tt.feeds, tt.sighted, got, tt.want)
		}
	}
}

// TestFileFacets follows one file through the writers that file it: none
// before its scan, the scan's on write, a new source and a name on a later
// ingest, which replaces the ecosystem and keeps every source.
func TestFileFacets(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	facets := func() []string {
		t.Helper()
		rows, err := st.pool.Query(ctx, `SELECT k.name FROM sample_facets f
			JOIN facets k ON k.id = f.facet_id JOIN samples s ON s.id = f.sample_id
			WHERE s.sha256 = $1 ORDER BY k.name`, digestOf("ext"))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
			out = append(out, n)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}

	ingest(ctx, t, st, QueueNew, Arrival{SHA256: digestOf("ext"), Size: 100, Path: "pool/ext", Feed: "open-vsx.org"})
	if got := facets(); got != nil {
		t.Errorf("before its scan: %q, want none", got)
	}
	judge(ctx, t, st, "ext", "benign", -1, nil, nil) // file type npm
	if got, want := facets(), []string{"eco:javascript", "source:openvsx"}; !slices.Equal(got, want) {
		t.Errorf("after its scan: %q, want %q", got, want)
	}
	ingest(ctx, t, st, QueueNew, Arrival{
		SHA256: digestOf("ext"), Size: 100, Path: "mirror/ext",
		Feed: "marketplace.visualstudio.com", Name: "pkg:vscode-extension/pub/ext",
	})
	if got, want := facets(), []string{"eco:vscode", "source:openvsx", "source:vscode"}; !slices.Equal(got, want) {
		t.Errorf("after a named arrival from another source: %q, want %q", got, want)
	}
	// Refiling what is filed changes nothing.
	if _, filed, err := st.FileFacets(ctx, 0, 10); err != nil || filed != 1 {
		t.Fatalf("file facets: %d filed, %v", filed, err)
	}
	if got, want := facets(), []string{"eco:vscode", "source:openvsx", "source:vscode"}; !slices.Equal(got, want) {
		t.Errorf("after refiling: %q, want %q", got, want)
	}

	// A sighting of its release, recorded later, files it under that feed.
	if _, err := st.AddSightings(ctx, []Sighting{{Source: "vsxsentry", Subject: "pkg:vscode-extension/pub/ext", Claim: "malicious"}}); err != nil {
		t.Fatal(err)
	}
	filedNow := []string{"eco:vscode", "feed:vsxsentry", "source:openvsx", "source:vscode"}
	if got := facets(); !slices.Equal(got, filedNow) {
		t.Errorf("after a sighting: %q, want %q", got, filedNow)
	}

	// Rows an older vocabulary filed: a name it has since renamed, and a name
	// still in use that no longer applies to this file (urlhaus only pointed
	// at it). The backfill takes the second away, the prune the first.
	file := func(name string) {
		t.Helper()
		if _, err := st.pool.Exec(ctx, `WITH k AS (INSERT INTO facets (name) VALUES ($2)
				ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id)
			INSERT INTO sample_facets (facet_id, sample_id) SELECT k.id, s.id FROM k, samples s WHERE s.sha256 = $1`,
			digestOf("ext"), name); err != nil {
			t.Fatal(err)
		}
	}
	file("source:open-vsx.org")
	file("feed:bazaar")
	file("source:urlhaus")
	if _, filed, err := st.FileFacets(ctx, 0, 10); err != nil || filed != 1 {
		t.Fatalf("file facets: %d filed, %v", filed, err)
	}
	if got := facets(); !slices.Equal(got, filedNow) {
		t.Errorf("after the backfill: %q, want %q", got, filedNow)
	}
	file("source:open-vsx.org")
	pruned, err := st.PruneFacets(ctx)
	if err != nil || !slices.Equal(pruned, []string{"source:open-vsx.org", "feed:bazaar"}) {
		t.Fatalf("pruned %q, %v; want the renamed source and feed", pruned, err)
	}
	if got := facets(); !slices.Equal(got, filedNow) {
		t.Errorf("after pruning: %q, want %q", got, filedNow)
	}
	if pruned, err := st.PruneFacets(ctx); err != nil || len(pruned) != 0 {
		t.Errorf("a second prune dropped %q, %v; want nothing", pruned, err)
	}
}
