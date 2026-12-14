package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

// These drive hopper.MoveLocation through storeCatalog, the catalog every
// production move records itself in, so the file protocol and the store's
// move SQL are tested together.

// moveFixture lays content down at each rel under a fresh data root and
// catalogues every one of them as a location of the same file.
func moveFixture(t *testing.T, content []byte, rels ...string) (st *store.Store, root, sha string) {
	t.Helper()
	_, st, _ = verdictAPI(t)
	root = t.TempDir()
	sha = testSHA256(content)
	arrivals := make([]store.Arrival, len(rels))
	for i, rel := range rels {
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, content, 0o440); err != nil {
			t.Fatal(err)
		}
		arrivals[i] = store.Arrival{
			SHA256: digestOf(sha), Size: int64(len(content)), Path: rel,
			Source: "forager", Label: "unknown", LabelSource: "forager",
		}
	}
	if _, err := st.Ingest(t.Context(), arrivals, store.QueueNew); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	return st, root, sha
}

// movePaths is every recorded path of sha, sorted.
func movePaths(t *testing.T, st *store.Store, sha string) []string {
	t.Helper()
	l, err := st.LabelOf(t.Context(), digestOf(sha))
	if err != nil {
		t.Fatalf("LabelOf: %v", err)
	}
	paths := slices.Clone(l.Paths)
	slices.Sort(paths)
	return paths
}

func writeFile(t *testing.T, name string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, b, 0o440); err != nil {
		t.Fatal(err)
	}
}

func TestMoveLocationMovesBundleAndCatalog(t *testing.T) {
	ctx := t.Context()
	oldRel, newRel := "incoming/forager/pkg/example.tgz", "pending/forager/pkg/example.tgz"
	content := []byte("sample bytes")
	st, root, sha := moveFixture(t, content, oldRel)
	oldAbs := filepath.Join(root, filepath.FromSlash(oldRel))
	newAbs := filepath.Join(root, filepath.FromSlash(newRel))
	writeFile(t, oldAbs+hopper.ProvenanceSidecarSuffix, []byte(`{"source":"test"}`))
	opts := hopper.MoveLocationOptions{DataRoot: root, SHA256: sha, OldPath: oldRel, NewPath: newRel}

	result, err := hopper.MoveLocation(ctx, storeCatalog{st}, opts)
	if err != nil {
		t.Fatalf("MoveLocation: %v", err)
	}
	if !result.Relocated || !result.SourceRemoved || result.BytesFreed != int64(len(content)) {
		t.Fatalf("result = %+v", result)
	}
	if got, err := os.ReadFile(newAbs); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("destination = %q, %v", got, err)
	}
	if got, err := os.ReadFile(newAbs + hopper.ProvenanceSidecarSuffix); err != nil || string(got) != `{"source":"test"}` {
		t.Fatalf("destination sidecar = %q, %v", got, err)
	}
	for _, name := range []string{oldAbs, oldAbs + hopper.ProvenanceSidecarSuffix} {
		if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("source remains at %s: %v", name, err)
		}
	}
	if got := movePaths(t, st, sha); !slices.Equal(got, []string{newRel}) {
		t.Fatalf("paths = %q, want [%s]", got, newRel)
	}
	if got := mvSample(t, st, sha); got.Label != "unknown" {
		t.Fatalf("label = %q, want unknown", got.Label)
	}

	// A lost success response is harmless: the source is gone, but the
	// verified destination and its catalog row are enough to finish the same
	// request again.
	if result, err := hopper.MoveLocation(ctx, storeCatalog{st}, opts); err != nil || !result.Relocated {
		t.Fatalf("repeated MoveLocation = %+v, %v", result, err)
	}
	if got := movePaths(t, st, sha); !slices.Equal(got, []string{newRel}) {
		t.Fatalf("paths after repeat = %q", got)
	}
}

// Two locations of one artifact legitimately record different acquisitions, so
// a destination that already holds a DIFFERENT sidecar must not stop the move.
// Oldest wins: fetch.at says when the bytes were acquired, and the earliest
// record is the one a later re-download cannot reconstruct.
//
// Before 2026-09-08 this aborted the move, forever: 8,243 samples retried it
// every few minutes, each attempt re-hashing both copies of the artifact and
// logging an ERROR about a rollback that had nothing to roll back.
func TestMoveLocationResolvesSidecarCollisionByAge(t *testing.T) {
	sidecar := func(at string) []byte {
		return []byte(`{"schema_version":"1.0","fetch":{"collector":"forager","category":"new","at":"` + at + `"}}`)
	}
	older, newer := sidecar("2026-08-28T03:28:00Z"), sidecar("2026-09-03T20:21:14Z")

	for _, tc := range []struct {
		name    string
		srcCar  []byte
		dstCar  []byte
		wantCar []byte
	}{
		{"destination older keeps its own", newer, older, older},
		{"source older replaces the destination's", older, newer, older},
		{"undated destination is left alone", older, []byte(`{"schema_version":"1.0"}`), []byte(`{"schema_version":"1.0"}`)},
		{"unreadable destination is left alone", older, []byte("not json"), []byte("not json")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldRel, newRel := "incoming/forager/pkg/example.tgz", "pending/forager/pkg/example.tgz"
			content := []byte("sample bytes")
			st, root, sha := moveFixture(t, content, oldRel)
			oldAbs := filepath.Join(root, filepath.FromSlash(oldRel))
			newAbs := filepath.Join(root, filepath.FromSlash(newRel))
			// The same artifact is already published at the destination — the
			// state that made these moves unfinishable.
			writeFile(t, newAbs, content)
			writeFile(t, oldAbs+hopper.ProvenanceSidecarSuffix, tc.srcCar)
			writeFile(t, newAbs+hopper.ProvenanceSidecarSuffix, tc.dstCar)

			result, err := hopper.MoveLocation(t.Context(), storeCatalog{st}, hopper.MoveLocationOptions{
				DataRoot: root, SHA256: sha, OldPath: oldRel, NewPath: newRel,
			})
			if err != nil {
				t.Fatalf("MoveLocation: %v", err)
			}
			if !result.Relocated {
				t.Fatalf("the move did not complete: %+v", result)
			}
			got, err := os.ReadFile(newAbs + hopper.ProvenanceSidecarSuffix)
			if err != nil {
				t.Fatalf("destination sidecar: %v", err)
			}
			if !bytes.Equal(got, tc.wantCar) {
				t.Errorf("destination sidecar = %s, want %s", got, tc.wantCar)
			}
			if _, err := os.Stat(oldAbs); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("source artifact remains: %v", err)
			}
		})
	}
}

// A move that crashed after recording its destination, with the bytes already
// linked there, is finished by the next attempt rather than refused.
func TestMoveLocationRecoversPreparedMove(t *testing.T) {
	ctx := t.Context()
	oldRel, newRel := "incoming/scan/a.bin", "review/scan/a.bin"
	st, root, sha := moveFixture(t, []byte("prepared move"), oldRel)
	newAbs := filepath.Join(root, filepath.FromSlash(newRel))
	if err := os.MkdirAll(filepath.Dir(newAbs), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, filepath.FromSlash(oldRel)), newAbs); err != nil {
		t.Fatal(err)
	}
	prepared, err := storeCatalog{st}.PrepareLocationMove(ctx, sha, oldRel, newRel, nil, "")
	if err != nil || !prepared {
		t.Fatalf("PrepareLocationMove = %v, %v", prepared, err)
	}
	if got := movePaths(t, st, sha); !slices.Equal(got, []string{oldRel, newRel}) {
		t.Fatalf("prepared paths = %q", got)
	}

	result, err := hopper.MoveLocation(ctx, storeCatalog{st}, hopper.MoveLocationOptions{
		DataRoot: root, SHA256: sha, OldPath: oldRel, NewPath: newRel,
	})
	if err != nil || !result.Relocated || !result.SourceRemoved {
		t.Fatalf("recovery = %+v, %v", result, err)
	}
	if got := movePaths(t, st, sha); !slices.Equal(got, []string{newRel}) {
		t.Fatalf("recovered paths = %q", got)
	}
}

func TestMoveLocationDoesNotClobberConflict(t *testing.T) {
	oldRel, newRel := "incoming/forager/a.bin", "pending/forager/a.bin"
	content := []byte("source")
	st, root, sha := moveFixture(t, content, oldRel)
	oldAbs := filepath.Join(root, filepath.FromSlash(oldRel))
	newAbs := filepath.Join(root, filepath.FromSlash(newRel))
	writeFile(t, newAbs, []byte("incumbent"))

	if _, err := hopper.MoveLocation(t.Context(), storeCatalog{st}, hopper.MoveLocationOptions{
		DataRoot: root, SHA256: sha, OldPath: oldRel, NewPath: newRel,
	}); err == nil {
		t.Fatal("MoveLocation accepted a conflicting destination")
	}
	if got, err := os.ReadFile(newAbs); err != nil || string(got) != "incumbent" {
		t.Fatalf("destination was clobbered: %q, %v", got, err)
	}
	if got, err := os.ReadFile(oldAbs); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("source changed: %q, %v", got, err)
	}
	if got := movePaths(t, st, sha); !slices.Equal(got, []string{oldRel}) {
		t.Fatalf("paths = %q, want the source alone", got)
	}
}

// A destination that holds these very bytes, under a row still naming a file
// that left long ago, is a duplicate, not a conflict: the move lands on it and
// the row passes to the file that is there. On 2026-12-14 the row of a
// promoted sample, left in pending/, stopped a review/ copy of a newrelic-cli
// upload moving onto the identical pending/ copy.
func TestMoveLocationTakesOverStaleRow(t *testing.T) {
	ctx := t.Context()
	oldRel, newRel := "review/scan/pkg/a.bin", "pending/scan/pkg/a.bin"
	content := []byte("source")
	st, root, sha := moveFixture(t, content, oldRel)
	oldAbs := filepath.Join(root, filepath.FromSlash(oldRel))
	newAbs := filepath.Join(root, filepath.FromSlash(newRel))
	writeFile(t, newAbs, content)
	gone := testSHA256([]byte("promoted long ago"))
	if _, err := st.Ingest(ctx, []store.Arrival{{
		SHA256: digestOf(gone), Size: 17, Path: newRel, Source: "scan", Label: "good", LabelSource: "promoter",
	}}, store.QueueNew); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	if _, err := hopper.MoveLocation(ctx, storeCatalog{st}, hopper.MoveLocationOptions{
		DataRoot: root, SHA256: sha, OldPath: oldRel, NewPath: newRel,
	}); err != nil {
		t.Fatalf("MoveLocation: %v", err)
	}
	if got, err := os.ReadFile(newAbs); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("destination = %q, %v", got, err)
	}
	if _, err := os.Stat(oldAbs); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source remains: %v", err)
	}
	if got := movePaths(t, st, sha); !slices.Equal(got, []string{newRel}) {
		t.Fatalf("paths = %q, want [%s]", got, newRel)
	}
	if got := movePaths(t, st, gone); len(got) != 0 {
		t.Fatalf("the stale row's file still has %q", got)
	}
}

// Two rulings racing in opposite directions over the same pair of copies must
// leave one of them, never neither.
func TestOppositeMovesKeepOneCopy(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	content := []byte("opposite moves must not remove both copies")
	a, b := "incoming/a", "pending/a"
	st, root, sha := moveFixture(t, content, a, b)

	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		go func() {
			<-start
			_, err := hopper.MoveLocation(ctx, storeCatalog{st}, hopper.MoveLocationOptions{
				DataRoot: root, SHA256: sha, OldPath: pair[0], NewPath: pair[1],
			})
			errs <- err
		}()
	}
	close(start)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	paths := movePaths(t, st, sha)
	if len(paths) != 1 {
		t.Fatalf("paths = %q, want one survivor", paths)
	}
	if got, err := os.ReadFile(filepath.Join(root, paths[0])); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("survivor %s = %q, %v", paths[0], got, err)
	}
}

// An artifact whose name already uses all of NAME_MAX has no room for a
// sidecar beside it; without one, it still moves.
func TestMoveLegacyLongNameWithoutSidecar(t *testing.T) {
	oldRel, newRel := "incoming/"+strings.Repeat("a", 250), "pending/short.bin"
	st, root, sha := moveFixture(t, []byte("legacy artifact"), oldRel)
	if err := os.MkdirAll(filepath.Join(root, "pending"), 0o750); err != nil {
		t.Fatal(err)
	}
	res, err := hopper.MoveLocation(t.Context(), storeCatalog{st}, hopper.MoveLocationOptions{
		DataRoot: root, SHA256: sha, OldPath: oldRel, NewPath: newRel,
	})
	if err != nil || !res.Relocated {
		t.Fatalf("move = %+v, %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(root, oldRel)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source remains: %v", err)
	}
	if got := movePaths(t, st, sha); !slices.Equal(got, []string{newRel}) {
		t.Fatalf("paths = %q", got)
	}
}
