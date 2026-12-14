package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/atomdrift-project/hopper"
)

// These drive hopper.DropLocation through storeCatalog, as drop-redundant does.

const (
	dropRel = "review/forager/javascript/a.tgz"
	keepRel = "pending/forager/javascript/a.tgz"
)

func dropOptions(root, sha string) hopper.DropLocationOptions {
	return hopper.DropLocationOptions{DataRoot: root, SHA256: sha, Path: dropRel, Keep: keepRel}
}

func TestDropLocationRemovesRedundantCopy(t *testing.T) {
	ctx := t.Context()
	content := []byte("package bytes")
	st, root, sha := moveFixture(t, content, dropRel, keepRel)
	dropAbs := filepath.Join(root, filepath.FromSlash(dropRel))
	keepAbs := filepath.Join(root, filepath.FromSlash(keepRel))
	sidecar := []byte(`{"source":"review copy"}`)
	writeFile(t, dropAbs+hopper.ProvenanceSidecarSuffix, sidecar)

	res, err := hopper.DropLocation(ctx, storeCatalog{st}, dropOptions(root, sha))
	if err != nil {
		t.Fatalf("DropLocation: %v", err)
	}
	if want := (hopper.DropLocationResult{Removed: true, Retired: true, BytesFreed: int64(len(content))}); res != want {
		t.Errorf("result %+v, want %+v", res, want)
	}
	for _, name := range []string{dropAbs, dropAbs + hopper.ProvenanceSidecarSuffix, filepath.Dir(dropAbs)} {
		if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s remains: %v", name, err)
		}
	}
	if got, err := os.ReadFile(keepAbs); err != nil || !bytes.Equal(got, content) {
		t.Errorf("keeper = %q, %v", got, err)
	}
	// The only acquisition record went with the copy dropped; it lives on
	// beside the keeper.
	if got, err := os.ReadFile(keepAbs + hopper.ProvenanceSidecarSuffix); err != nil || !bytes.Equal(got, sidecar) {
		t.Errorf("keeper's sidecar = %q, %v", got, err)
	}
	if got := movePaths(t, st, sha); !slices.Equal(got, []string{keepRel}) {
		t.Errorf("paths %q, want the keeper alone", got)
	}
	if _, err := hopper.DropLocation(ctx, storeCatalog{st}, dropOptions(root, sha)); err == nil {
		t.Error("a second drop of a copy no longer recorded succeeded")
	}
}

func TestDropLocationKeepsCopyTheKeeperDoesNotMatch(t *testing.T) {
	ctx := t.Context()
	content := []byte("package bytes")
	st, root, sha := moveFixture(t, content, dropRel, keepRel)
	dropAbs := filepath.Join(root, filepath.FromSlash(dropRel))
	keepAbs := filepath.Join(root, filepath.FromSlash(keepRel))
	other := bytes.ToUpper(content) // the same size, so only the hash tells
	if err := os.Chmod(keepAbs, 0o640); err != nil {
		t.Fatal(err)
	}
	writeFile(t, keepAbs, other)

	if _, err := hopper.DropLocation(ctx, storeCatalog{st}, dropOptions(root, sha)); err == nil {
		t.Fatal("DropLocation dropped a copy the keeper does not hold")
	}
	if got, err := os.ReadFile(dropAbs); err != nil || !bytes.Equal(got, content) {
		t.Errorf("copy to drop = %q, %v; want it untouched", got, err)
	}
	got := movePaths(t, st, sha)
	if want := []string{keepRel, dropRel}; !slices.Equal(got, want) {
		t.Errorf("paths %q, want %q", got, want)
	}
}

func TestDropLocationNeedsTheKeeperRecorded(t *testing.T) {
	content := []byte("package bytes")
	st, root, sha := moveFixture(t, content, dropRel)
	dropAbs := filepath.Join(root, filepath.FromSlash(dropRel))
	writeFile(t, filepath.Join(root, filepath.FromSlash(keepRel)), content) // on disk, never catalogued

	if _, err := hopper.DropLocation(t.Context(), storeCatalog{st}, dropOptions(root, sha)); err == nil {
		t.Fatal("DropLocation trusted an uncatalogued keeper")
	}
	if _, err := os.Stat(dropAbs); err != nil {
		t.Errorf("copy to drop: %v; want it untouched", err)
	}
}

// A drop interrupted after removing the file resumes by retiring the row.
func TestDropLocationRetiresACopyAlreadyGone(t *testing.T) {
	content := []byte("package bytes")
	st, root, sha := moveFixture(t, content, dropRel, keepRel)
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(dropRel))); err != nil {
		t.Fatal(err)
	}
	res, err := hopper.DropLocation(t.Context(), storeCatalog{st}, dropOptions(root, sha))
	if err != nil || res != (hopper.DropLocationResult{Retired: true}) {
		t.Fatalf("DropLocation = %+v, %v; want the row retired alone", res, err)
	}
	if got := movePaths(t, st, sha); !slices.Equal(got, []string{keepRel}) {
		t.Errorf("paths %q, want the keeper alone", got)
	}
}

// Removing one name of a hard-linked pair frees nothing, and needs no hash.
func TestDropLocationOfAHardLink(t *testing.T) {
	content := []byte("package bytes")
	st, root, sha := moveFixture(t, content, dropRel, keepRel)
	dropAbs := filepath.Join(root, filepath.FromSlash(dropRel))
	keepAbs := filepath.Join(root, filepath.FromSlash(keepRel))
	if err := os.Remove(keepAbs); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(dropAbs, keepAbs); err != nil {
		t.Fatal(err)
	}
	res, err := hopper.DropLocation(t.Context(), storeCatalog{st}, dropOptions(root, sha))
	if err != nil || res != (hopper.DropLocationResult{Removed: true, Retired: true}) {
		t.Fatalf("DropLocation = %+v, %v; want removed and retired, nothing freed", res, err)
	}
	if got, err := os.ReadFile(keepAbs); err != nil || !bytes.Equal(got, content) {
		t.Errorf("keeper = %q, %v", got, err)
	}
}
