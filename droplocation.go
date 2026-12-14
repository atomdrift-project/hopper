package hopper

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// DropLocationOptions names one redundant copy of a file and the copy that
// keeps its bytes. Paths are slash-separated and relative to DataRoot.
type DropLocationOptions struct {
	DataRoot string
	SHA256   string
	Path     string // the copy to remove
	Keep     string // another recorded copy of the same file, which stays
}

// DropLocationResult reports what a drop did.
type DropLocationResult struct {
	Removed    bool  // the copy's file was on disk, and is gone
	Retired    bool  // the copy's catalog row is gone
	BytesFreed int64 // zero when the copy was a hard link of the one kept
}

// DropLocation removes the copy of a file at opts.Path, because the copy at
// opts.Keep already holds its bytes: nothing needs to move, so the drop is a
// move whose destination is already published. Before removing anything it
// confirms the keeper is recorded for the file and, on disk, is the source's
// inode or hashes to the file's sha256. The source's provenance sidecar is
// settled onto the keeper as a move would settle it, then the source file is
// removed and its row retired.
//
// It holds the content lock every move of these bytes takes, so no move can
// take the keeper away while it works. A source already gone from disk only
// has its row retired: that is where a drop interrupted between the two
// halves resumes.
func DropLocation(ctx context.Context, cat MoveCatalog, opts DropLocationOptions) (DropLocationResult, error) {
	var result DropLocationResult
	sha := strings.ToLower(strings.TrimSpace(opts.SHA256))
	if !isLowerHexSHA256(sha) {
		return result, fmt.Errorf("hopper: invalid sha256 %q", opts.SHA256)
	}
	if opts.Path == opts.Keep {
		return result, errors.New("hopper: the copy to drop is the copy to keep")
	}
	root, dropAbs, err := resolveMovePath(opts.DataRoot, opts.Path)
	if err != nil {
		return result, fmt.Errorf("hopper: drop path: %w", err)
	}
	_, keepAbs, err := resolveMovePath(root, opts.Keep)
	if err != nil {
		return result, fmt.Errorf("hopper: keep path: %w", err)
	}

	contentLock, err := lockMoveContent(ctx, root, sha)
	if err != nil {
		return result, err
	}
	defer contentLock.Close() //nolint:errcheck // closing releases the advisory lock

	dropRecorded, keepRecorded, err := cat.TopLevelLocationsRecorded(ctx, sha, opts.Path, opts.Keep)
	if err != nil {
		return result, err
	}
	if !dropRecorded || !keepRecorded {
		return result, fmt.Errorf("hopper: not both copies are recorded for %s (drop %v, keep %v)", sha, dropRecorded, keepRecorded)
	}

	locked, err := lockMoveSource(ctx, dropAbs)
	if errors.Is(err, os.ErrNotExist) {
		return retireDroppedLocation(ctx, cat, opts, sha, result)
	}
	if err != nil {
		return result, fmt.Errorf("hopper: lock copy to drop: %w", err)
	}
	defer locked.Close() //nolint:errcheck // closing releases the advisory lock
	info, err := locked.Stat()
	if err != nil {
		return result, fmt.Errorf("hopper: stat locked copy to drop: %w", err)
	}
	if !info.Mode().IsRegular() {
		return result, fmt.Errorf("hopper: copy to drop is not a regular file: %s", dropAbs)
	}
	// The keeper is what survives, so it is what gets checked: its inode is
	// the source's, or it hashes to the sha256 the source was ingested under.
	if err := checkPublished(ctx, info, keepAbs, sha); err != nil {
		return result, fmt.Errorf("hopper: copy to keep does not hold these bytes: %w", err)
	}
	keep, err := os.Lstat(keepAbs)
	if err != nil {
		return result, fmt.Errorf("hopper: restat copy to keep: %w", err)
	}
	linked := os.SameFile(info, keep)

	if _, _, err := publishMoveSidecar(ctx, dropAbs, keepAbs); err != nil {
		return result, fmt.Errorf("hopper: settle sidecar onto the copy kept: %w", err)
	}
	current, err := os.Stat(dropAbs)
	if err != nil {
		return result, fmt.Errorf("hopper: restat copy to drop: %w", err)
	}
	if !os.SameFile(info, current) {
		return result, fmt.Errorf("hopper: copy to drop changed while locked: %s", dropAbs)
	}
	if err := removeMoveFile(dropAbs + ProvenanceSidecarSuffix); err != nil {
		return result, fmt.Errorf("hopper: remove sidecar of the copy dropped: %w", err)
	}
	if err := os.Remove(dropAbs); err != nil {
		return result, fmt.Errorf("hopper: remove copy to drop: %w", err)
	}
	result.Removed = true
	if !linked {
		result.BytesFreed = info.Size()
	}
	if err := syncMoveDir(filepath.Dir(dropAbs)); err != nil {
		return result, fmt.Errorf("hopper: sync directory of the copy dropped: %w", err)
	}
	pruneMoveParents(filepath.Dir(dropAbs), filepath.Join(root, filepath.FromSlash(moveRoot(opts.Path))))
	return retireDroppedLocation(ctx, cat, opts, sha, result)
}

// retireDroppedLocation retires the dropped copy's row, the keeper's row
// standing, and logs the drop.
func retireDroppedLocation(
	ctx context.Context, cat MoveCatalog, opts DropLocationOptions, sha string, result DropLocationResult,
) (DropLocationResult, error) {
	retired, err := cat.FinishLocationMove(ctx, sha, opts.Path, opts.Keep)
	if err != nil {
		return result, err
	}
	if !retired {
		return result, fmt.Errorf("hopper: the copy kept, %s, is no longer recorded; %s left for the next walk", opts.Keep, opts.Path)
	}
	result.Retired = true
	slog.InfoContext(ctx, "sample location dropped",
		"sha256", sha, "path", opts.Path, "keep", opts.Keep,
		"removed", result.Removed, "bytes_freed", result.BytesFreed)
	return result, nil
}
