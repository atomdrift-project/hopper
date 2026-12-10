package hopper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
