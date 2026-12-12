package store

import (
	"errors"
	"testing"
)

// A file only public uploads brought in, itself or inside an archive, is
// uploaded; one that came any other way too, or that a scan fetched from a
// registry, is not.
func TestOrigin(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	archive().write(ctx, t, st) // package bytes holds script bytes
	pkg, script := digestOf("package bytes"), digestOf("script bytes")
	origin := func(sha []byte) Origin {
		t.Helper()
		o, err := st.Origin(ctx, sha)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}

	if o := origin(script); !o.Uploaded {
		t.Errorf("a file held at no path: %+v, want uploaded: nothing says it is public", o)
	}
	ingest(ctx, t, st, QueueNew, Arrival{SHA256: pkg, Size: 4000, Path: "incoming/scan/pkg.tgz", Source: "upload", Feed: "website"})
	if o := origin(pkg); !o.Uploaded || !o.Members || o.FileType != "npm" || o.Size != 4000 {
		t.Errorf("a website upload: %+v, want uploaded, with members, npm, 4000 bytes", o)
	}
	if o := origin(script); !o.Uploaded || o.Members || o.FileType != "javascript" {
		t.Errorf("a member of a website upload: %+v, want uploaded, no members, javascript", o)
	}
	ingest(ctx, t, st, QueueNew, Arrival{SHA256: pkg, Path: "npm/left-pad-1.3.0.tgz", Source: "forager", Feed: "npm"})
	if origin(pkg).Uploaded || origin(script).Uploaded {
		t.Error("an upload crawled too, and its member: uploaded, want public")
	}

	fetch := []byte(`{"fetch":{"collector":"scan+w1","url":"https://example.test/a.tgz"}}`)
	for _, tc := range []struct {
		name     string
		arrival  Arrival
		uploaded bool
	}{
		{"an api upload", Arrival{Feed: "api"}, true},
		{"an api upload claiming a package", Arrival{Feed: "api", Name: "pkg:npm/claimed", Version: "1.0.0"}, true},
		{"a registry release a scan fetched", Arrival{Feed: "api", Name: "pkg:npm/fetched", Version: "1.0.0", Provenance: fetch}, false},
		{"a generic package a scan fetched", Arrival{Feed: "website", Name: "pkg:generic/x", Version: "1", Provenance: fetch}, true},
		{"a URL a scan fetched", Arrival{Feed: "website", Name: "https://example.test/a.tgz", Provenance: fetch}, true},
		{"another uploader", Arrival{Feed: "other"}, false},
		{"an upload naming no uploader", Arrival{}, false},
	} {
		sha := digestOf(tc.name)
		a := tc.arrival
		a.SHA256, a.Size, a.Path, a.Source = sha, 100, "incoming/scan/"+tc.name, "upload"
		ingest(ctx, t, st, QueueNew, a)
		if o := origin(sha); o.Uploaded != tc.uploaded {
			t.Errorf("%s: uploaded %v, want %v", tc.name, o.Uploaded, tc.uploaded)
		}
	}

	if _, err := st.Origin(ctx, digestOf("nowhere")); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown file: %v, want ErrNotFound", err)
	}
}
