package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestFetchedDropRemove(t *testing.T) {
	data := t.TempDir()
	outside := t.TempDir()
	write := func(dir, rel string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("page"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const (
		page   = "pending/scan/sha/dropbox.com/51/b1/51b1/SSLLibrary.dll"
		shared = "pending/scan/sha/dropbox.com/aa/bb/aabb/a.dll"
	)
	write(data, page)
	write(data, shared)
	write(data, "pending/scan/sha/dropbox.com/aa/bb/aabb/other") // keeps its directory
	write(outside, "victim")
	root, err := os.OpenRoot(data)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() }) //nolint:errcheck // Read-only handle on a test directory.

	d := fetchedDrop{root: root}
	escape, err := filepath.Rel(data, filepath.Join(outside, "victim"))
	if err != nil {
		t.Fatal(err)
	}
	d.remove([]string{page, shared, "pending/scan/sha/dropbox.com/gone/x", filepath.ToSlash(escape)})

	if d.removed != 2 || d.missing != 1 || d.failed != 1 {
		t.Errorf("removed %d, missing %d, failed %d; want 2, 1, 1", d.removed, d.missing, d.failed)
	}
	for _, gone := range []string{page, filepath.Dir(page), shared} {
		if _, err := os.Stat(filepath.Join(data, gone)); !os.IsNotExist(err) {
			t.Errorf("%s still there (%v)", gone, err)
		}
	}
	for _, stays := range []string{filepath.Join(data, filepath.Dir(shared), "other"), filepath.Join(outside, "victim")} {
		if _, err := os.Stat(stays); err != nil {
			t.Errorf("%s: %v; want it kept", stays, err)
		}
	}
}

func TestParseFetchedFilter(t *testing.T) {
	t.Run("empty flags yield an unfiltered FetchedFilter", func(t *testing.T) {
		got, err := parseFetchedFilter("", "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got.FileTypes) != 0 || len(got.URLPrefixes) != 0 {
			t.Fatalf("got %+v, want empty filter", got)
		}
	})

	t.Run("file types are trimmed and lowercased and URL prefixes kept verbatim", func(t *testing.T) {
		got, err := parseFetchedFilter(" HTML , Unknown ", "https://github.com/, http://github.com/")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !slices.Equal(got.FileTypes, []string{"html", "unknown"}) {
			t.Errorf("FileTypes = %q, want [html unknown]", got.FileTypes)
		}
		if !slices.Equal(got.URLPrefixes, []string{"https://github.com/", "http://github.com/"}) {
			t.Errorf("URLPrefixes = %q, want [https://github.com/ http://github.com/]", got.URLPrefixes)
		}
	})

	t.Run("malformed filters are rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name, fileTypes, urlPrefixes string
		}{
			{"blank file types", " , ", ""},
			{"blank url prefixes", "", " , "},
			{"missing scheme", "", "github.com/"},
			{"unsupported scheme", "", "ftp://github.com/"},
			{"missing host", "", "https://"},
		} {
			if _, err := parseFetchedFilter(tc.fileTypes, tc.urlPrefixes); err == nil {
				t.Errorf("%s: expected error, got nil", tc.name)
			}
		}
	})
}
