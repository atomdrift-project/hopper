package store

import (
	"slices"
	"testing"
)

func TestFacetsOf(t *testing.T) {
	for _, tt := range []struct {
		name, fileType string
		feeds          []string
		want           []string
	}{
		{"", "", nil, nil},
		{"pkg:npm/left-pad", "npm", []string{"npmjs.org"}, []string{"eco:javascript", "source:npm"}},
		{
			"pkg:vscode-extension/pub/ext?repository_url=https:%2F%2Fopen-vsx.org", "vsix",
			[]string{"open-vsx.org", "urlhaus"},
			[]string{"eco:vscode", "source:openvsx", "source:urlhaus"},
		},
		// A distro package's ecosystem and source are both its distro.
		{"pkg:rpm/fedora/curl", "rpm", nil, []string{"eco:fedora", "source:fedora"}},
		{"pkg:apk/wolfi/curl", "apk", nil, []string{"eco:wolfi", "source:wolfi"}},
		{"pkg:alpm/arch/curl", "", []string{"archlinux.org"}, []string{"eco:arch", "source:arch"}},
		{"pkg:alpm/aur/yay", "", nil, []string{"eco:arch", "source:aur"}},
		{"pkg:freebsd/curl", "", []string{"pkg.freebsd.org"}, []string{"eco:freebsd", "source:freebsd"}},
		{"pkg:rpm/redhat/curl", "rpm", nil, []string{"eco:linux", "source:redhat"}},
		{"pkg:apk/curl", "apk", nil, []string{"eco:linux", "source:apk"}},
		{"", "pe", []string{"triage", "bad feed!"}, []string{"eco:windows", "source:triage"}},
	} {
		if got := facetsOf(tt.name, tt.fileType, tt.feeds); !slices.Equal(got, tt.want) {
			t.Errorf("facetsOf(%q, %q, %q) = %q, want %q", tt.name, tt.fileType, tt.feeds, got, tt.want)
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

	// A source filed under a name the vocabulary has since renamed, as an
	// older writer filed it, goes with the prune; the current names stay.
	if _, err := st.pool.Exec(ctx, `WITH k AS (INSERT INTO facets (name) VALUES ('source:open-vsx.org') RETURNING id)
		INSERT INTO sample_facets (facet_id, sample_id) SELECT k.id, s.id FROM k, samples s WHERE s.sha256 = $1`, digestOf("ext")); err != nil {
		t.Fatal(err)
	}
	pruned, err := st.PruneFacets(ctx)
	if err != nil || !slices.Equal(pruned, []string{"source:open-vsx.org"}) {
		t.Fatalf("pruned %q, %v; want the renamed source", pruned, err)
	}
	if got, want := facets(), []string{"eco:vscode", "source:openvsx", "source:vscode"}; !slices.Equal(got, want) {
		t.Errorf("after pruning: %q, want %q", got, want)
	}
	if pruned, err := st.PruneFacets(ctx); err != nil || len(pruned) != 0 {
		t.Errorf("a second prune dropped %q, %v; want nothing", pruned, err)
	}
}
