package hopper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRebasePoolPath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		pool string
		want string
	}{
		{"incoming/forager/pkg/a.tgz", PoolPending, "pending/forager/pkg/a.tgz"},
		{"pending/forager/pkg/a.tgz", PoolReview, "review/forager/pkg/a.tgz"},
		{"review/forager/pkg/a.tgz", PoolIncoming, "incoming/forager/pkg/a.tgz"},
		{"unknown/foraged/pkg/a.tgz", PoolPending, "pending/foraged/pkg/a.tgz"},
	} {
		got, err := RebasePoolPath(tc.in, tc.pool)
		if err != nil {
			t.Fatalf("RebasePoolPath(%q, %q): %v", tc.in, tc.pool, err)
		}
		if got != tc.want {
			t.Fatalf("RebasePoolPath(%q, %q) = %q, want %q", tc.in, tc.pool, got, tc.want)
		}
	}
	for _, in := range []string{"incoming", "incoming/../escape", "/incoming/a", "bad/a"} {
		if _, err := RebasePoolPath(in, PoolPending); err == nil {
			t.Errorf("RebasePoolPath(%q) accepted invalid path", in)
		}
	}
}

func TestMoveLocationMovesBundleAndCatalog(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	root := t.TempDir()
	oldRel := "incoming/forager/pkg/example.tgz"
	newRel := "pending/forager/pkg/example.tgz"
	content := []byte("sample bytes")
	sha := moveTestSHA(content)
	oldAbs := filepath.Join(root, filepath.FromSlash(oldRel))
	newAbs := filepath.Join(root, filepath.FromSlash(newRel))
	if err := os.MkdirAll(filepath.Dir(oldAbs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldAbs, content, 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldAbs+ProvenanceSidecarSuffix, []byte(`{"source":"test"}`), 0o440); err != nil {
		t.Fatal(err)
	}
	mustInsert(t, ctx, db, &Sample{SHA256: sha, Path: oldRel, Label: "unknown", LabelSource: "forager"})

	result, err := db.MoveLocation(ctx, MoveLocationOptions{
		DataRoot: root,
		SHA256:   sha,
		OldPath:  oldRel,
		NewPath:  newRel,
	})
	if err != nil {
		t.Fatalf("MoveLocation: %v", err)
	}
	if !result.Relocated || !result.SourceRemoved || result.BytesFreed != int64(len(content)) {
		t.Fatalf("result = %+v", result)
	}
	if got, err := os.ReadFile(newAbs); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("destination = %q, %v", got, err)
	}
	if got, err := os.ReadFile(newAbs + ProvenanceSidecarSuffix); err != nil || string(got) != `{"source":"test"}` {
		t.Fatalf("destination sidecar = %q, %v", got, err)
	}
	for _, name := range []string{oldAbs, oldAbs + ProvenanceSidecarSuffix} {
		if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("source remains at %s: %v", name, err)
		}
	}
	locations, err := db.LocationsForSHA(ctx, sha)
	if err != nil {
		t.Fatal(err)
	}
	if len(locations) != 1 || locations[0].Path != newRel {
		t.Fatalf("locations = %+v", locations)
	}
	retired, err := db.RetiredLocationsForSHA(ctx, sha)
	if err != nil {
		t.Fatal(err)
	}
	if len(retired) != 1 || retired[0].Path != oldRel || retired[0].Reason != "move" || retired[0].SuccessorPath != newRel {
		t.Fatalf("retired locations = %+v", retired)
	}
	sample, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatal(err)
	}
	if sample.Path != newRel || sample.Label != "unknown" || sample.LabelSource != "forager" {
		t.Fatalf("sample = %+v", sample)
	}

	// A lost success response is harmless: source is gone, but the verified
	// destination and catalog row are enough to finish the same request again.
	result, err = db.MoveLocation(ctx, MoveLocationOptions{
		DataRoot: root,
		SHA256:   sha,
		OldPath:  oldRel,
		NewPath:  newRel,
	})
	if err != nil || !result.Relocated {
		t.Fatalf("idempotent MoveLocation = %+v, %v", result, err)
	}
	retired, err = db.RetiredLocationsForSHA(ctx, sha)
	if err != nil || len(retired) != 1 {
		t.Fatalf("idempotent retired locations = %+v, %v", retired, err)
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
			ctx := context.Background()
			db := openTestDBContext(t, ctx)
			root := t.TempDir()
			oldRel := "incoming/forager/pkg/example.tgz"
			newRel := "sighted/foraged/forager/pkg/example.tgz"
			content := []byte("sample bytes")
			sha := moveTestSHA(content)
			oldAbs := filepath.Join(root, filepath.FromSlash(oldRel))
			newAbs := filepath.Join(root, filepath.FromSlash(newRel))
			for _, dir := range []string{filepath.Dir(oldAbs), filepath.Dir(newAbs)} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			// The same artifact is already published at the destination — the
			// state that made these moves unfinishable.
			for _, name := range []string{oldAbs, newAbs} {
				if err := os.WriteFile(name, content, 0o440); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(oldAbs+ProvenanceSidecarSuffix, tc.srcCar, 0o440); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(newAbs+ProvenanceSidecarSuffix, tc.dstCar, 0o440); err != nil {
				t.Fatal(err)
			}
			mustInsert(t, ctx, db, &Sample{SHA256: sha, Path: oldRel, Label: "unknown", LabelSource: "forager"})

			result, err := db.MoveLocation(ctx, MoveLocationOptions{
				DataRoot: root, SHA256: sha, OldPath: oldRel, NewPath: newRel,
			})
			if err != nil {
				t.Fatalf("MoveLocation: %v", err)
			}
			if !result.Relocated {
				t.Fatalf("the move did not complete: %+v", result)
			}
			got, err := os.ReadFile(newAbs + ProvenanceSidecarSuffix)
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

func TestMoveLocationRecoversPreparedMove(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	root := t.TempDir()
	oldRel := "incoming/scan/a.bin"
	newRel := "review/scan/a.bin"
	content := []byte("prepared move")
	sha := moveTestSHA(content)
	oldAbs := filepath.Join(root, filepath.FromSlash(oldRel))
	newAbs := filepath.Join(root, filepath.FromSlash(newRel))
	if err := os.MkdirAll(filepath.Dir(oldAbs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(newAbs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldAbs, content, 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(oldAbs, newAbs); err != nil {
		t.Fatal(err)
	}
	mustInsert(t, ctx, db, &Sample{SHA256: sha, Path: oldRel, Label: "unknown"})
	prepared, err := db.PrepareLocationMove(ctx, sha, oldRel, newRel, nil, "")
	if err != nil || !prepared {
		t.Fatalf("prepareLocationMove = %v, %v", prepared, err)
	}
	locations, err := db.LocationsForSHA(ctx, sha)
	if err != nil || len(locations) != 2 {
		t.Fatalf("prepared locations = %+v, %v", locations, err)
	}

	result, err := db.MoveLocation(ctx, MoveLocationOptions{
		DataRoot: root,
		SHA256:   sha,
		OldPath:  oldRel,
		NewPath:  newRel,
	})
	if err != nil || !result.Relocated || !result.SourceRemoved {
		t.Fatalf("recovery = %+v, %v", result, err)
	}
	locations, err = db.LocationsForSHA(ctx, sha)
	if err != nil || len(locations) != 1 || locations[0].Path != newRel {
		t.Fatalf("recovered locations = %+v, %v", locations, err)
	}
	retired, err := db.RetiredLocationsForSHA(ctx, sha)
	if err != nil || len(retired) != 1 || retired[0].Path != oldRel || retired[0].SuccessorPath != newRel {
		t.Fatalf("recovered retired locations = %+v, %v", retired, err)
	}
}

func TestMoveLocationRelabelClearsSkipTimestamp(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	root := t.TempDir()
	oldRel := "review/scan/a.bin"
	newRel := "pending/scan/a.bin"
	content := []byte("reviewed sample")
	sha := moveTestSHA(content)
	oldAbs := filepath.Join(root, filepath.FromSlash(oldRel))
	if err := os.MkdirAll(filepath.Dir(oldAbs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldAbs, content, 0o440); err != nil {
		t.Fatal(err)
	}
	mustInsert(t, ctx, db, &Sample{SHA256: sha, Path: oldRel, Label: "unknown"})
	if _, err := db.lite.ExecContext(ctx, `
		UPDATE samples SET skip = 'stuck', skipped_at = ? WHERE sha256 = ?`, now(), sha); err != nil {
		t.Fatal(err)
	}

	if _, err := db.MoveLocation(ctx, MoveLocationOptions{
		DataRoot: root,
		SHA256:   sha,
		OldPath:  oldRel,
		NewPath:  newRel,
		Relabel:  &LocationRelabel{Label: "good", Source: "review"},
	}); err != nil {
		t.Fatalf("MoveLocation: %v", err)
	}
	var skip string
	var skippedAt any
	if err := db.lite.QueryRowContext(ctx,
		`SELECT skip, skipped_at FROM samples WHERE sha256 = ?`, sha,
	).Scan(&skip, &skippedAt); err != nil {
		t.Fatal(err)
	}
	if skip != "" || skippedAt != nil {
		t.Fatalf("skip state = %q, %v; want empty and NULL", skip, skippedAt)
	}
}

func TestMoveLocationDoesNotClobberConflict(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	root := t.TempDir()
	oldRel := "incoming/forager/a.bin"
	newRel := "pending/forager/a.bin"
	content := []byte("source")
	sha := moveTestSHA(content)
	oldAbs := filepath.Join(root, filepath.FromSlash(oldRel))
	newAbs := filepath.Join(root, filepath.FromSlash(newRel))
	for _, name := range []string{oldAbs, newAbs} {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(oldAbs, content, 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newAbs, []byte("incumbent"), 0o440); err != nil {
		t.Fatal(err)
	}
	mustInsert(t, ctx, db, &Sample{SHA256: sha, Path: oldRel, Label: "unknown"})
	if _, err := db.MoveLocation(ctx, MoveLocationOptions{
		DataRoot: root, SHA256: sha, OldPath: oldRel, NewPath: newRel,
	}); err == nil {
		t.Fatal("MoveLocation accepted conflicting destination")
	}
	if got, err := os.ReadFile(newAbs); err != nil || string(got) != "incumbent" {
		t.Fatalf("destination was clobbered: %q, %v", got, err)
	}
	if got, err := os.ReadFile(oldAbs); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("source changed: %q, %v", got, err)
	}
}

func TestLockMoveSourceHonorsContext(t *testing.T) {
	t.Parallel()
	name := filepath.Join(t.TempDir(), "sample")
	if err := os.WriteFile(name, []byte("sample"), 0o600); err != nil {
		t.Fatal(err)
	}
	held, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close() //nolint:errcheck // releasing the test lock; nothing depends on the close
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	locked, err := lockMoveSource(ctx, name)
	if locked != nil {
		locked.Close() //nolint:errcheck // test is already failing
		t.Fatal("lockMoveSource acquired a held lock")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lockMoveSource error = %v, want context deadline", err)
	}
}

func moveTestSHA(content []byte) string {
	sum := sha256.Sum256(content)
	return fmt.Sprintf("%x", sum[:])
}

// crossDeviceDir returns a temporary directory on a different filesystem from
// want, skipping the test when the machine offers only one.
//
// The donor path exists precisely because /data/samples/incoming (zroot/hot)
// and /data/samples/good (tank) are separate pools. A same-filesystem test
// cannot reach it: os.Link(src, dst) simply succeeds and publishMoveFile never
// looks for a donor.
func crossDeviceDir(t *testing.T, want string) string {
	t.Helper()
	var target syscall.Stat_t
	if err := syscall.Stat(want, &target); err != nil {
		t.Fatal(err)
	}
	// t.TempDir() lives on os.TempDir(), which may be the very filesystem
	// this helper is trying to escape, so the bases are probed by hand.
	for _, base := range []string{"/dev/shm", os.TempDir(), os.Getenv("HOME")} { //nolint:usetesting // see above
		if base == "" {
			continue
		}
		var candidate syscall.Stat_t
		if err := syscall.Stat(base, &candidate); err != nil || candidate.Dev == target.Dev {
			continue
		}
		dir, err := os.MkdirTemp(base, "hopper-xdev-") //nolint:usetesting // must land on base, not os.TempDir()
		if err != nil {
			continue
		}
		t.Cleanup(func() { os.RemoveAll(dir) }) //nolint:errcheck // best-effort test cleanup
		return dir
	}
	t.Skip("no second filesystem available to exercise the cross-device donor path")
	return ""
}

func moveTestInode(t *testing.T, name string) uint64 {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(name, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

// TestPublishMoveFilePrefersDonorOverCopy is the point of the whole donor path:
// when the source is on another filesystem but the destination's own pool
// already holds the bytes, publish by hard link and copy nothing. On the real
// corpus this is the difference between moving ~900 GB off the hot pool and
// also writing ~900 GB into tank.
func TestPublishMoveFilePrefersDonorOverCopy(t *testing.T) {
	ctx := context.Background()
	dstRoot := t.TempDir()
	srcRoot := crossDeviceDir(t, dstRoot)

	content := []byte("shipped inside a package we already collected")
	sha := moveTestSHA(content)
	src := filepath.Join(srcRoot, "incoming.tgz")
	donor := filepath.Join(dstRoot, "already-good.tgz")
	dst := filepath.Join(dstRoot, "promoted", "example.tgz")
	for _, name := range []string{src, donor} {
		if err := os.WriteFile(name, content, 0o440); err != nil {
			t.Fatal(err)
		}
	}

	created, err := publishMoveFile(ctx, src, dst, sha, []string{donor})
	if err != nil {
		t.Fatalf("publishMoveFile: %v", err)
	}
	if !created {
		t.Fatal("destination was not created")
	}
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("destination = %q, %v", got, err)
	}
	// Sharing an inode with the donor is the assertion that no bytes were
	// copied; equal content alone would also pass on the copy path.
	if moveTestInode(t, dst) != moveTestInode(t, donor) {
		t.Error("destination does not share the donor's inode: it was copied, not linked")
	}
}

// TestPublishMoveFileRejectsWrongDonor: a donor is kept only if the file that
// actually appears at the destination is the source's size. A catalog row whose
// file was since replaced by another build must not publish those bytes.
func TestPublishMoveFileRejectsWrongDonor(t *testing.T) {
	ctx := context.Background()
	dstRoot := t.TempDir()
	srcRoot := crossDeviceDir(t, dstRoot)

	content := []byte("the real sample bytes")
	sha := moveTestSHA(content)
	src := filepath.Join(srcRoot, "incoming.tgz")
	if err := os.WriteFile(src, content, 0o440); err != nil {
		t.Fatal(err)
	}
	liar := filepath.Join(dstRoot, "mislabelled.tgz")
	if err := os.WriteFile(liar, []byte("entirely different bytes"), 0o440); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dstRoot, "promoted", "example.tgz")

	created, err := publishMoveFile(ctx, src, dst, sha, []string{liar})
	if err != nil {
		t.Fatalf("publishMoveFile: %v", err)
	}
	if !created {
		t.Fatal("destination was not created")
	}
	// The bad donor is rejected and the copy fallback runs, so the destination
	// holds the right bytes and is nobody's link.
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("destination = %q, %v", got, err)
	}
	if moveTestInode(t, dst) == moveTestInode(t, liar) {
		t.Error("destination is linked to the mismatched donor")
	}
	if got, err := os.ReadFile(liar); err != nil || string(got) != "entirely different bytes" {
		t.Errorf("donor was modified: %q, %v", got, err)
	}
}

func TestSelectMoveDonors(t *testing.T) {
	root := "/data/samples"
	locs := func(paths ...string) []*SampleLocation {
		out := make([]*SampleLocation, 0, len(paths))
		for _, p := range paths {
			out = append(out, &SampleLocation{Path: p})
		}
		return out
	}
	tests := []struct {
		name   string
		oldRel string
		newRel string
		locs   []*SampleLocation
		want   []string
	}{
		{
			name:   "same pool donor is offered",
			oldRel: "incoming/forager/a.tgz",
			newRel: "good/foraged-promote/a.tgz",
			locs:   locs("incoming/forager/a.tgz", "good/foraged/mint/a.tgz"),
			want:   []string{"/data/samples/good/foraged/mint/a.tgz"},
		},
		{
			// incoming/ is a different pool on a different vdev; linking there
			// is EXDEV, so it is not worth a syscall.
			name:   "other pools are skipped",
			oldRel: "incoming/forager/a.tgz",
			newRel: "good/foraged-promote/a.tgz",
			locs:   locs("incoming/forager/b.tgz", "pending/foraged/a.tgz", "bad/foraged/a.tgz"),
			want:   []string{},
		},
		{
			name:   "source and destination are never donors",
			oldRel: "good/foraged/a.tgz",
			newRel: "good/foraged-promote/a.tgz",
			locs:   locs("good/foraged/a.tgz", "good/foraged-promote/a.tgz"),
			want:   []string{},
		},
		{
			name:   "capped so a damaged sha cannot cost unbounded hashes",
			oldRel: "incoming/forager/a.tgz",
			newRel: "good/foraged-promote/a.tgz",
			locs:   locs("good/1.tgz", "good/2.tgz", "good/3.tgz", "good/4.tgz", "good/5.tgz", "good/6.tgz"),
			want: []string{
				"/data/samples/good/1.tgz", "/data/samples/good/2.tgz",
				"/data/samples/good/3.tgz", "/data/samples/good/4.tgz",
			},
		},
		{
			name:   "traversal in a catalog path is not resolved",
			oldRel: "incoming/forager/a.tgz",
			newRel: "good/foraged-promote/a.tgz",
			locs:   locs("good/../../etc/passwd"),
			want:   []string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pool, _, _ := strings.Cut(tt.newRel, "/")
			got := selectMoveDonors(tt.locs, root, pool, tt.oldRel, tt.newRel)
			if len(got) != len(tt.want) {
				t.Fatalf("donors = %v, want %v", got, tt.want)
			}
			for i := range got {
				if filepath.ToSlash(got[i]) != tt.want[i] {
					t.Errorf("donor[%d] = %s, want %s", i, got[i], tt.want[i])
				}
			}
		})
	}
}

// writeDedupeFile writes content at rel under root and returns the absolute path.
func writeDedupeFile(t *testing.T, root, rel string, content []byte) string {
	t.Helper()
	abs := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, content, 0o440); err != nil {
		t.Fatal(err)
	}
	return abs
}

func TestLinkDuplicateLocations(t *testing.T) {
	ctx := context.Background()
	content := []byte("bytes stored twice because two images shipped them")
	sha := moveTestSHA(content)
	other := []byte("something else entirely, recorded by nobody")

	t.Run("collapses duplicate copies", func(t *testing.T) {
		root := t.TempDir()
		a := writeDedupeFile(t, root, "good/a.tgz", content)
		b := writeDedupeFile(t, root, "good/b.tgz", content)

		result, err := LinkDuplicateLocations(ctx, root, sha, []string{"good/a.tgz", "good/b.tgz"}, false)
		if err != nil {
			t.Fatal(err)
		}
		if result.Linked != 1 || result.Skipped != 0 || result.BytesSaved != int64(len(content)) {
			t.Fatalf("result = %+v", result)
		}
		if moveTestInode(t, a) != moveTestInode(t, b) {
			t.Error("copies were not collapsed onto one inode")
		}
		// Both observations must still resolve: the catalog was never updated,
		// so a path that stopped working would now be a lie.
		for _, name := range []string{a, b} {
			if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, content) {
				t.Errorf("%s = %q, %v", name, got, err)
			}
		}
	})

	t.Run("is idempotent", func(t *testing.T) {
		root := t.TempDir()
		writeDedupeFile(t, root, "good/a.tgz", content)
		if err := os.Link(filepath.Join(root, "good", "a.tgz"), filepath.Join(root, "good", "b.tgz")); err != nil {
			t.Fatal(err)
		}
		result, err := LinkDuplicateLocations(ctx, root, sha, []string{"good/a.tgz", "good/b.tgz"}, false)
		if err != nil {
			t.Fatal(err)
		}
		if result.Linked != 0 || result.Skipped != 0 {
			t.Fatalf("result = %+v, want a no-op on already-shared inodes", result)
		}
	})

	t.Run("never overwrites a victim holding other bytes", func(t *testing.T) {
		root := t.TempDir()
		writeDedupeFile(t, root, "good/a.tgz", content)
		z := writeDedupeFile(t, root, "good/z.tgz", other)

		result, err := LinkDuplicateLocations(ctx, root, sha, []string{"good/a.tgz", "good/z.tgz"}, false)
		if err != nil {
			t.Fatal(err)
		}
		if result.Linked != 0 || result.Skipped != 1 {
			t.Fatalf("result = %+v", result)
		}
		// Those bytes are unaccounted for, which is exactly why they must
		// survive for someone to look at.
		if got, err := os.ReadFile(z); err != nil || !bytes.Equal(got, other) {
			t.Fatalf("mismatched copy was destroyed: %q, %v", got, err)
		}
	})

	t.Run("skips the whole group when the survivor is wrong", func(t *testing.T) {
		root := t.TempDir()
		a := writeDedupeFile(t, root, "good/a.tgz", other) // sorts first, becomes survivor
		z := writeDedupeFile(t, root, "good/z.tgz", content)

		result, err := LinkDuplicateLocations(ctx, root, sha, []string{"good/a.tgz", "good/z.tgz"}, false)
		if err != nil {
			t.Fatal(err)
		}
		if result.Linked != 0 || result.Skipped != 2 {
			t.Fatalf("result = %+v", result)
		}
		if got, err := os.ReadFile(a); err != nil || !bytes.Equal(got, other) {
			t.Errorf("survivor was modified: %q, %v", got, err)
		}
		if got, err := os.ReadFile(z); err != nil || !bytes.Equal(got, content) {
			t.Errorf("good copy was overwritten from a bad survivor: %q, %v", got, err)
		}
	})

	t.Run("dry run changes nothing", func(t *testing.T) {
		root := t.TempDir()
		a := writeDedupeFile(t, root, "good/a.tgz", content)
		b := writeDedupeFile(t, root, "good/b.tgz", content)

		result, err := LinkDuplicateLocations(ctx, root, sha, []string{"good/a.tgz", "good/b.tgz"}, true)
		if err != nil {
			t.Fatal(err)
		}
		if result.Linked != 1 || result.BytesSaved != int64(len(content)) {
			t.Fatalf("result = %+v", result)
		}
		if moveTestInode(t, a) == moveTestInode(t, b) {
			t.Error("dry run collapsed the copies")
		}
	})

	t.Run("absent copies are skipped", func(t *testing.T) {
		root := t.TempDir()
		writeDedupeFile(t, root, "good/a.tgz", content)

		result, err := LinkDuplicateLocations(ctx, root, sha, []string{"good/a.tgz", "good/gone.tgz"}, false)
		if err != nil {
			t.Fatal(err)
		}
		if result.Linked != 0 || result.Skipped != 1 {
			t.Fatalf("result = %+v", result)
		}
	})
}

func TestMoveLocationRebasesMembers(t *testing.T) {
	for _, backend := range testBackends {
		t.Run(backend.name, func(t *testing.T) {
			db := backend.open(t)
			ctx := context.Background()
			root := t.TempDir()
			content := []byte("archive bytes for move")
			sha := moveTestSHA(content)
			oldRel, newRel := "incoming/a%_.tgz", "pending/a%_.tgz"
			writeDedupeFile(t, root, oldRel, content)
			mustInsert(t, ctx, db, &Sample{SHA256: sha, Path: oldRel, Label: "good"})
			child, shared := strings.Repeat("a", 64), strings.Repeat("b", 64)
			mustInsert(t, ctx, db, &Sample{SHA256: child, Path: oldRel + "!!nested.zip!lib.js", Parent: sha, Label: "good"})
			mustInsert(t, ctx, db, &Sample{SHA256: shared, Path: "good/standalone.js", Label: "good"})
			for _, loc := range []*SampleLocation{
				{SHA256: shared, Path: oldRel + "!!shared.js", ParentSHA256: sha},
				{SHA256: child, Path: newRel + "!!nested.zip!lib.js", ParentSHA256: sha},
				{SHA256: child, Path: "incoming/aXX.tgz!!other.js", ParentSHA256: sha},
			} {
				if err := db.UpsertLocation(ctx, loc); err != nil {
					t.Fatal(err)
				}
			}
			opts := MoveLocationOptions{DataRoot: root, SHA256: sha, OldPath: oldRel, NewPath: newRel}
			for range 2 {
				if _, err := db.MoveLocation(ctx, opts); err != nil {
					t.Fatal(err)
				}
			}
			s, err := db.SampleBySHA256(ctx, child)
			if err != nil || s.Path != newRel+"!!nested.zip!lib.js" {
				t.Fatalf("child: %+v %v", s, err)
			}
			s, err = db.SampleBySHA256(ctx, shared)
			if err != nil || s.Path != "good/standalone.js" {
				t.Fatalf("shared primary changed: %+v %v", s, err)
			}
			locs, err := db.LocationsForSHA(ctx, child)
			if err != nil || len(locs) != 2 {
				t.Fatalf("member locations: %+v %v", locs, err)
			}
			for _, loc := range locs {
				if strings.HasPrefix(loc.Path, oldRel+"!!") {
					t.Fatalf("stale member: %s", loc.Path)
				}
			}
		})
	}
}

func TestMovedArchiveRejectsStaleMemberPaths(t *testing.T) {
	for _, backend := range testBackends {
		t.Run(backend.name, func(t *testing.T) {
			db := backend.open(t)
			ctx := context.Background()
			root := t.TempDir()
			content := []byte("archive with delayed analysis")
			sha := moveTestSHA(content)
			old, middle, last := "incoming/a.tgz", "pending/a.tgz", "review/a.tgz"
			writeDedupeFile(t, root, old, content)
			parent := &Sample{SHA256: sha, Path: old, Label: "good"}
			mustInsert(t, ctx, db, parent)
			for _, pair := range [][2]string{{old, middle}, {middle, last}} {
				if _, err := db.MoveLocation(ctx, MoveLocationOptions{DataRoot: root, SHA256: sha, OldPath: pair[0], NewPath: pair[1]}); err != nil {
					t.Fatal(err)
				}
			}
			// These observations were built using snapshots taken before either move.
			one, two, three := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
			mustInsert(t, ctx, db, &Sample{SHA256: one, Parent: sha, Path: old + "!!one.js", Label: "good"})
			if _, _, err := db.InsertSampleBatch(ctx, []*Sample{{SHA256: two, Parent: sha, Path: middle + "!!two.js", Label: "good"}, {SHA256: three, Parent: sha, Path: old + "!!three.js", Label: "good"}}); err != nil {
				t.Fatal(err)
			}
			if err := db.UpsertLocation(ctx, &SampleLocation{SHA256: one, ParentSHA256: sha, Path: old + "!!four.js"}); err != nil {
				t.Fatal(err)
			}
			if err := db.UpsertLocationBatch(ctx, []*SampleLocation{{SHA256: one, ParentSHA256: sha, Path: middle + "!!five.js"}}); err != nil {
				t.Fatal(err)
			}
			for _, child := range []string{one, two, three} {
				locs, err := db.LocationsForSHA(ctx, child)
				if err != nil {
					t.Fatal(err)
				}
				for _, loc := range locs {
					if !strings.HasPrefix(loc.Path, last+"!!") {
						t.Fatalf("stale member: %s", loc.Path)
					}
				}
				s, err := db.SampleBySHA256(ctx, child)
				if err != nil || !strings.HasPrefix(s.Path, last+"!!") {
					t.Fatalf("stale primary: %+v %v", s, err)
				}
			}
			// Reacquiring the source is a genuine observation, not another stale result.
			if err := db.UpsertLocation(ctx, &SampleLocation{SHA256: sha, Path: old}); err != nil {
				t.Fatal(err)
			}
			if err := db.UpsertLocation(ctx, &SampleLocation{SHA256: one, ParentSHA256: sha, Path: old + "!!restored.js"}); err != nil {
				t.Fatal(err)
			}
			locs, err := db.LocationsForSHA(ctx, one)
			if err != nil {
				t.Fatal(err)
			}
			restored := false
			for _, loc := range locs {
				restored = restored || loc.Path == old+"!!restored.js"
			}
			if !restored {
				t.Fatal("restored source observation lost")
			}
		})
	}
}

func TestOppositeMovesKeepOneCopy(t *testing.T) {
	db := openTestDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	root := t.TempDir()
	content := []byte("opposite moves must not remove both copies")
	sha := moveTestSHA(content)
	a, b := "incoming/a", "pending/a"
	writeDedupeFile(t, root, a, content)
	writeDedupeFile(t, root, b, content)
	mustInsert(t, ctx, db, &Sample{SHA256: sha, Path: a, Label: "unknown"})
	if err := db.UpsertLocation(ctx, &SampleLocation{SHA256: sha, Path: b}); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		go func() {
			<-start
			_, err := db.MoveLocation(ctx, MoveLocationOptions{DataRoot: root, SHA256: sha, OldPath: pair[0], NewPath: pair[1]})
			errs <- err
		}()
	}
	close(start)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	locs, err := db.TopLevelLocationsForSHA(ctx, sha)
	if err != nil || len(locs) != 1 {
		t.Fatalf("locations: %+v %v", locs, err)
	}
	if got, err := os.ReadFile(filepath.Join(root, locs[0].Path)); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("survivor: %q %v", got, err)
	}
}

func TestMoveLocationRebasesMultipleBatches(t *testing.T) {
	for _, backend := range testBackends {
		t.Run(backend.name, func(t *testing.T) {
			db := backend.open(t)
			ctx := t.Context()
			root := t.TempDir()
			content := []byte("archive with many repeated members")
			sha, child := moveTestSHA(content), strings.Repeat("d", 64)
			old, last := "incoming/big.tgz", "pending/big.tgz"
			writeDedupeFile(t, root, old, content)
			mustInsert(t, ctx, db, &Sample{SHA256: sha, Path: old, Label: "good"})
			mustInsert(t, ctx, db, &Sample{SHA256: child, Path: old + "!!0000", Parent: sha, Label: "good"})
			var locs []*SampleLocation
			for i := 1; i < 1005; i++ {
				locs = append(locs, &SampleLocation{SHA256: child, ParentSHA256: sha, Path: fmt.Sprintf("%s!!%04d", old, i)})
			}
			// An already-recorded destination must merge rather than fail uniqueness.
			locs = append(locs, &SampleLocation{SHA256: child, ParentSHA256: sha, Path: last + "!!0777"})
			if err := db.UpsertLocationBatch(ctx, locs); err != nil {
				t.Fatal(err)
			}
			if _, err := db.SampleBySHA256(ctx, child); err != nil {
				t.Fatal(err)
			} // warm the read cache
			if _, err := db.MoveLocation(ctx, MoveLocationOptions{DataRoot: root, SHA256: sha, OldPath: old, NewPath: last}); err != nil {
				t.Fatal(err)
			}
			after, err := db.LocationsForSHA(ctx, child)
			if err != nil || len(after) != 1005 {
				t.Fatalf("locations=%d, %v", len(after), err)
			}
			for _, loc := range after {
				if !strings.HasPrefix(loc.Path, last+"!!") {
					t.Fatalf("stale member: %s", loc.Path)
				}
			}
			s, err := db.SampleBySHA256(ctx, child)
			if err != nil || s.Path != last+"!!0000" {
				t.Fatalf("primary: %+v %v", s, err)
			}
		})
	}
}

// A walk stages paths for hours while moves keep committing. A path the walk
// saw before a move retired it must not be re-learned when the walk finishes:
// on 2026-11-01 that resurrected 65,558 incoming/ rows whose bytes were already
// in pending/, and draino spent pressure relief "moving" them for nothing. A
// file that genuinely reappears after the move must still be learned.
func TestReconcileDoesNotResurrectLocationMovedDuringWalk(t *testing.T) {
	for name, open := range map[string]func(*testing.T) *DB{"sqlite": openTestDB, "postgres": openDisposablePG} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			db := open(t)
			root := t.TempDir()
			oldRel := "incoming/forager/pkg/walked.tgz"
			newRel := "pending/forager/pkg/walked.tgz"
			content := []byte("moved while the walk was running " + name)
			sha := moveTestSHA(content)
			oldAbs := filepath.Join(root, filepath.FromSlash(oldRel))
			if err := os.MkdirAll(filepath.Dir(oldAbs), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(oldAbs, content, 0o440); err != nil {
				t.Fatal(err)
			}
			mustInsert(t, ctx, db, &Sample{SHA256: sha, Path: oldRel, Label: "unknown", LabelSource: "forager"})

			stageWalk(t, ctx, db, loc(sha, oldRel))
			if _, err := db.MoveLocation(ctx, MoveLocationOptions{DataRoot: root, SHA256: sha, OldPath: oldRel, NewPath: newRel}); err != nil {
				t.Fatalf("MoveLocation: %v", err)
			}
			if _, err := db.ReconcilePools(ctx, func(p string) string { return filepath.Join(root, p) }, false); err != nil {
				t.Fatalf("ReconcilePools: %v", err)
			}
			assertLocationPaths(t, ctx, db, sha, newRel)

			// The bytes come back at the old path after the move: a later walk
			// sees them after the retirement and must learn the path again.
			time.Sleep(5 * time.Millisecond)
			if err := os.MkdirAll(filepath.Dir(oldAbs), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(oldAbs, content, 0o440); err != nil {
				t.Fatal(err)
			}
			stageWalk(t, ctx, db, loc(sha, oldRel), loc(sha, newRel))
			if _, err := db.ReconcilePools(ctx, func(p string) string { return filepath.Join(root, p) }, false); err != nil {
				t.Fatalf("ReconcilePools: %v", err)
			}
			assertLocationPaths(t, ctx, db, sha, oldRel, newRel)
		})
	}
}

func assertLocationPaths(t *testing.T, ctx context.Context, db *DB, sha string, want ...string) {
	t.Helper()
	locations, err := db.LocationsForSHA(ctx, sha)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(locations))
	for _, l := range locations {
		if l.ParentSHA256 == "" {
			got = append(got, l.Path)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("top-level locations = %v, want %v", got, want)
	}
}

func TestMoveLegacyLongNameWithoutSidecar(t *testing.T) {
	ctx := t.Context()
	db := openTestDB(t)
	root := t.TempDir()
	content := []byte("legacy artifact")
	sha := moveTestSHA(content)
	oldRel := "incoming/" + strings.Repeat("a", 250)
	newRel := "pending/short.bin"
	for _, dir := range []string{"incoming", "pending"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, oldRel), content, 0o600); err != nil {
		t.Fatal(err)
	}
	mustInsert(t, ctx, db, &Sample{SHA256: sha, Path: oldRel, Label: "unknown"})
	res, err := db.MoveLocation(ctx, MoveLocationOptions{DataRoot: root, SHA256: sha, OldPath: oldRel, NewPath: newRel})
	if err != nil || !res.Relocated {
		t.Fatalf("move = %+v, %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(root, oldRel)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source remains: %v", err)
	}
}

// TestCheckPublished pins which destinations are settled by metadata alone.
// The unreadable destination is the proof that the same-inode and
// different-size cases never read sample bytes: hashing it would fail.
func TestCheckPublished(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	content := []byte("sample bytes")
	sha := moveTestSHA(content)
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, content, 0o440); err != nil {
		t.Fatal(err)
	}
	srcInfo, err := os.Lstat(src)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte, mode os.FileMode) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := filepath.Join(dir, "link")
	if err := os.Link(src, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(src, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(src, 0o640) }) //nolint:errcheck // best-effort so TempDir can clean up

	if err := checkPublished(ctx, srcInfo, link, sha); err != nil {
		t.Errorf("same inode: %v", err)
	}
	if err := checkPublished(ctx, srcInfo, write("short", []byte("x"), 0), sha); err == nil {
		t.Error("different size accepted")
	}
	if err := checkPublished(ctx, srcInfo, filepath.Join(dir, "absent"), sha); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("absent = %v, want ErrNotExist", err)
	}
	if err := checkPublished(ctx, srcInfo, write("copy", content, 0o440), sha); err != nil {
		t.Errorf("equal copy: %v", err)
	}
	if err := checkPublished(ctx, srcInfo, write("impostor", []byte("SAMPLE BYTES"), 0o440), sha); err == nil {
		t.Error("same-size impostor accepted")
	}
}

func TestCopyMoveFile(t *testing.T) {
	dir := t.TempDir()
	content := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, content, 0o440); err != nil {
		t.Fatal(err)
	}
	copyTo := func(ctx context.Context) (int64, []byte, error) {
		t.Helper()
		in, err := os.Open(src)
		if err != nil {
			t.Fatal(err)
		}
		defer in.Close() //nolint:errcheck // read-only
		out, err := os.CreateTemp(dir, "dst")
		if err != nil {
			t.Fatal(err)
		}
		defer out.Close() //nolint:errcheck // test file
		n, copyErr := copyMoveFile(ctx, out, in)
		got, err := os.ReadFile(out.Name())
		if err != nil {
			t.Fatal(err)
		}
		return n, got, copyErr
	}

	n, got, err := copyTo(context.Background())
	if err != nil || n != int64(len(content)) || !bytes.Equal(got, content) {
		t.Fatalf("copy = %d bytes, equal=%v, err=%v", n, bytes.Equal(got, content), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if n, _, err := copyTo(ctx); !errors.Is(err, context.Canceled) || n != 0 {
		t.Fatalf("cancelled copy = %d bytes, err=%v", n, err)
	}
}
