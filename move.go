package hopper

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const movePartialPrefix = ".hopper-move-"

// ErrLocationLabelChanged means consolidation must re-read the classification.
var ErrLocationLabelChanged = errors.New("hopper: location classification changed or is unresolved")

var errDedupeMetadata = errors.New("hopper: dedupe metadata changed or is inconsistent")

// LocationRelabel optionally applies a classification transition while moving
// a physical location. A nil relabel makes the operation path-only.
type LocationRelabel struct {
	Label  string
	Source string
}

// MoveLocationOptions identifies one exact physical observation and its
// deterministic destination. Paths are slash-separated and relative to
// DataRoot.
type MoveLocationOptions struct {
	// ExpectedLabel guards consolidation against a changed or unresolved ruling.
	ExpectedLabel string
	Relabel       *LocationRelabel
	DataRoot      string
	SHA256        string
	OldPath       string
	NewPath       string
}

// MoveLocationResult reports durable progress for one physical move.
type MoveLocationResult struct {
	Relocated     bool
	SourceRemoved bool
	BytesFreed    int64
}

// RebasePoolPath replaces the workflow root of rel with destination while
// preserving every path component below it.
func RebasePoolPath(rel, destination string) (string, error) {
	if !isWorkflowPool(destination, false) {
		return "", fmt.Errorf("hopper: invalid destination pool %q", destination)
	}
	if rel == "" || strings.Contains(rel, "\\") || path.IsAbs(rel) || path.Clean(rel) != rel {
		return "", fmt.Errorf("hopper: invalid pool path %q", rel)
	}
	root, suffix, ok := strings.Cut(rel, "/")
	if !ok || suffix == "" || !isWorkflowPool(root, true) {
		return "", fmt.Errorf("hopper: path is outside a workflow pool: %q", rel)
	}
	return destination + "/" + suffix, nil
}

func isWorkflowPool(root string, legacy bool) bool {
	switch root {
	case PoolIncoming, PoolPending, PoolReview:
		return true
	case PoolLegacyUnknown:
		return legacy
	default:
		return false
	}
}

// MoveLocation moves one exact top-level location and updates its catalog state.
// The destination is published and recorded before the source is removed. The
// old sample_locations row is retained until cleanup succeeds, making it the
// durable retry record for every crash window without a separate moves table.
func (db *DB) MoveLocation(ctx context.Context, opts MoveLocationOptions) (MoveLocationResult, error) {
	return moveLocation(ctx, db, opts, true)
}

// MoveCatalog is what a move asks of a catalog: whether either end is
// recorded, to record the destination (and any label change) before the
// source is removed, to retire the source after, and where else the same
// bytes sit to publish by hard link. DB is one; cmd/hopper adapts the verdict
// schema's store to it.
type MoveCatalog interface {
	TopLevelLocationsRecorded(ctx context.Context, sha, first, second string) (firstOK, secondOK bool, err error)
	PrepareLocationMove(ctx context.Context, sha, oldRel, newRel string, relabel *LocationRelabel, expectedLabel string) (bool, error)
	FinishLocationMove(ctx context.Context, sha, oldRel, newRel string) (bool, error)
	DonorLocationsForSHA(ctx context.Context, sha, pool string, limit int) ([]*SampleLocation, error)
}

// MoveLocation moves one physical location as DB.MoveLocation does,
// recording it in cat.
func MoveLocation(ctx context.Context, cat MoveCatalog, opts MoveLocationOptions) (MoveLocationResult, error) {
	return moveLocation(ctx, cat, opts, true)
}

// Unverified consolidation can only adopt an existing catalogued destination;
// it never publishes or copies sample bytes. Ordinary moves publish it.
//
// Neither hashes the bytes it moves. The catalogued sha256 was computed when
// the source was ingested, ZFS checksums every block since, and the source is
// locked and identity-checked here, so rereading a sample would only confirm
// what is already known — at the cost of a full read through the busiest
// disks on the host. Bytes are hashed only where metadata cannot decide: a
// destination that already holds a different inode of the same size, or a
// destination left behind by a move whose source is gone.
func moveLocation(ctx context.Context, cat MoveCatalog, opts MoveLocationOptions, verify bool) (MoveLocationResult, error) {
	var result MoveLocationResult
	sha := strings.ToLower(strings.TrimSpace(opts.SHA256))
	if !isLowerHexSHA256(sha) {
		return result, fmt.Errorf("hopper: invalid sha256 %q", opts.SHA256)
	}
	if opts.OldPath == opts.NewPath && opts.Relabel == nil {
		return result, errors.New("hopper: source and destination paths are identical")
	}
	root, oldAbs, err := resolveMovePath(opts.DataRoot, opts.OldPath)
	if err != nil {
		return result, fmt.Errorf("hopper: source path: %w", err)
	}
	_, newAbs, err := resolveMovePath(root, opts.NewPath)
	if err != nil {
		return result, fmt.Errorf("hopper: destination path: %w", err)
	}

	// Serialize all moves of these bytes, including opposite moves whose source
	// paths differ. Source-only locks cannot stop both sides unlinking each other.
	contentLock, err := lockMoveContent(ctx, root, sha)
	if err != nil {
		return result, err
	}
	defer contentLock.Close() //nolint:errcheck // closing releases the advisory lock

	if !verify {
		_, recorded, err := cat.TopLevelLocationsRecorded(ctx, sha, opts.OldPath, opts.NewPath)
		if err != nil {
			return result, err
		}
		if !recorded {
			return result, fmt.Errorf("%w: destination is not recorded", errDedupeMetadata)
		}
	}
	locked, err := lockMoveSource(ctx, oldAbs)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return result, fmt.Errorf("hopper: lock source: %w", err)
		}
		return recoverMissingLocationMove(ctx, cat, opts, root, sha, verify)
	}
	defer locked.Close() //nolint:errcheck // closing releases the advisory lock

	info, err := locked.Stat()
	if err != nil {
		return result, fmt.Errorf("hopper: stat locked source: %w", err)
	}
	if !info.Mode().IsRegular() {
		return result, fmt.Errorf("hopper: source is not a regular file: %s", oldAbs)
	}
	current, err := os.Stat(oldAbs)
	if err != nil {
		return result, fmt.Errorf("hopper: restat locked source: %w", err)
	}
	if !os.SameFile(info, current) {
		return result, fmt.Errorf("hopper: source changed while waiting for lock: %s", oldAbs)
	}
	// A renamed pool can already hold the correct bytes while the content's
	// label still needs its ruling. Audit that transition without publishing
	// or removing the artifact or its provenance sidecar.
	if opts.OldPath == opts.NewPath {
		prepared, err := cat.PrepareLocationMove(ctx, sha, opts.OldPath, opts.NewPath, opts.Relabel, opts.ExpectedLabel)
		if err != nil {
			return result, err
		}
		if !prepared {
			return result, errors.New("hopper: same-path ruling requires a recorded location")
		}
		result.Relocated = true
		return result, nil
	}

	// Bytes identical to these may already sit inside the destination's pool —
	// an OS image's members are ~88% shared with the previous release, and a
	// promoted sample often ships inside a package that was collected earlier.
	// Publishing by hard link instead of by copy is why moving 900 GB out of
	// the hot pool does not also write 900 GB into tank.
	var artifactCreated bool
	var destinationInfo os.FileInfo
	if verify {
		donors := moveDonors(ctx, cat, root, sha, opts.OldPath, opts.NewPath)
		artifactCreated, err = publishMoveFile(ctx, oldAbs, newAbs, sha, donors)
	} else {
		destinationInfo, err = checkMoveDestination(ctx, newAbs, sha, false)
		if err == nil && destinationInfo.Size() != info.Size() {
			err = fmt.Errorf("%w: copies have different sizes", errDedupeMetadata)
		}
	}
	if err != nil {
		return result, fmt.Errorf("hopper: publish sample: %w", err)
	}

	sidecarCreated, sidecarPresent, err := publishMoveSidecar(ctx, oldAbs, newAbs)
	if err != nil {
		// The cause, not just its cleanup: this is what stops the move, and it
		// used to reach nobody — the caller folds it into a result record while
		// the log carried only the rollback.
		slog.WarnContext(ctx, "move aborted: sidecar could not be published",
			"src", oldAbs, "dst", newAbs, "error", err)
		if rbErr := rollbackMoveDestination(newAbs, artifactCreated, sidecarCreated); rbErr != nil {
			// The destination keeps whatever was published before the sidecar
			// failed; the catalog still points at the source, so the move is
			// safe to retry, but the leftover needs an operator's eye.
			slog.ErrorContext(ctx, "move rollback failed; destination may hold a partial copy",
				"dst", newAbs, "error", rbErr)
		}
		return result, fmt.Errorf("hopper: publish sidecar: %w", err)
	}

	prepared, err := cat.PrepareLocationMove(ctx, sha, opts.OldPath, opts.NewPath, opts.Relabel, opts.ExpectedLabel)
	if err != nil {
		return result, err
	}
	if !prepared {
		if err := rollbackMoveDestination(newAbs, artifactCreated, sidecarCreated); err != nil {
			return result, fmt.Errorf("hopper: catalog rejected the move and the destination could not be rolled back: %w", err)
		}
		return result, errors.New("hopper: source location disappeared during move")
	}
	current, err = os.Stat(oldAbs)
	if err != nil {
		return result, fmt.Errorf("hopper: restat source before cleanup: %w", err)
	}
	if !os.SameFile(info, current) {
		return result, fmt.Errorf("hopper: source changed during move: %s", oldAbs)
	}

	if !verify {
		currentDestination, err := os.Lstat(newAbs)
		if err != nil {
			return result, err
		}
		if !sameDedupeFile(destinationInfo, currentDestination) || !sameDedupeFile(info, current) {
			return result, fmt.Errorf("%w: files changed during consolidation", errDedupeMetadata)
		}
	}
	if sidecarPresent {
		if err := removeMoveFile(oldAbs + ProvenanceSidecarSuffix); err != nil {
			return result, fmt.Errorf("hopper: remove source sidecar: %w", err)
		}
	}
	if err := os.Remove(oldAbs); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return result, fmt.Errorf("hopper: remove source: %w", err)
		}
	} else {
		result.SourceRemoved = true
		result.BytesFreed = info.Size()
	}
	if err := syncMoveDir(filepath.Dir(oldAbs)); err != nil {
		return result, fmt.Errorf("hopper: sync source directory: %w", err)
	}

	finished, err := cat.FinishLocationMove(ctx, sha, opts.OldPath, opts.NewPath)
	if err != nil {
		return result, err
	}
	result.Relocated = finished
	pruneMoveParents(filepath.Dir(oldAbs), filepath.Join(root, filepath.FromSlash(moveRoot(opts.OldPath))))
	logLocationMove(ctx, opts, result, false)
	return result, nil
}

func recoverMissingLocationMove(
	ctx context.Context, cat MoveCatalog, opts MoveLocationOptions, root, sha string, verify bool,
) (MoveLocationResult, error) {
	var result MoveLocationResult
	newAbs := filepath.Join(root, filepath.FromSlash(opts.NewPath))
	oldAbs := filepath.Join(root, filepath.FromSlash(opts.OldPath))
	if _, err := checkMoveDestination(ctx, newAbs, sha, verify); err != nil {
		return result, fmt.Errorf("hopper: source missing and destination unusable: %w", err)
	}
	prepared, err := cat.PrepareLocationMove(ctx, sha, opts.OldPath, opts.NewPath, opts.Relabel, opts.ExpectedLabel)
	if err != nil {
		return result, err
	}
	if !prepared {
		return result, errors.New("hopper: source and destination locations are absent from catalog")
	}
	finished, err := cat.FinishLocationMove(ctx, sha, opts.OldPath, opts.NewPath)
	if err != nil {
		return result, err
	}
	result.Relocated = finished
	pruneMoveParents(filepath.Dir(oldAbs), filepath.Join(root, filepath.FromSlash(moveRoot(opts.OldPath))))
	logLocationMove(ctx, opts, result, true)
	return result, nil
}

func logLocationMove(ctx context.Context, opts MoveLocationOptions, result MoveLocationResult, recovered bool) {
	if !result.Relocated {
		return
	}
	slog.InfoContext(ctx, "sample location moved",
		"sha256", strings.ToLower(strings.TrimSpace(opts.SHA256)),
		"old_path", opts.OldPath,
		"new_path", opts.NewPath,
		"source_removed", result.SourceRemoved,
		"bytes_freed", result.BytesFreed,
		"recovered", recovered)
}

func moveRoot(rel string) string {
	root, _, _ := strings.Cut(rel, "/")
	return root
}

func resolveMovePath(dataRoot, rel string) (root, resolved string, err error) {
	if dataRoot == "" {
		return "", "", errors.New("empty data root")
	}
	// A backslash is only a path separator on Windows. On Unix it is an ordinary
	// filename byte, and systemd escapes "-" as `\x2d` in unit names, so an
	// exploded OS image legitimately contains files like
	// `system-systemd\x2dcryptsetup.slice`. Rejecting those outright stranded
	// every such member in the hot pool permanently: draino re-fed them each
	// episode, hopper refused each one, and the pool could never drain.
	// Containment is already guaranteed below by the cleaned-path and
	// prefix-of-root checks, which do not depend on this.
	if rel == "" || path.IsAbs(rel) || path.Clean(rel) != rel {
		return "", "", fmt.Errorf("invalid relative path %q", rel)
	}
	if filepath.Separator == '\\' && strings.Contains(rel, "\\") {
		return "", "", fmt.Errorf("invalid relative path %q", rel)
	}
	root, err = filepath.Abs(dataRoot)
	if err != nil {
		return "", "", err
	}
	root = filepath.Clean(root)
	resolved = filepath.Join(root, filepath.FromSlash(rel))
	if resolved == root || !strings.HasPrefix(resolved, root+string(filepath.Separator)) {
		return "", "", fmt.Errorf("path escapes data root: %q", rel)
	}
	return root, resolved, nil
}

// A fixed set of 256 walker-ignored lock files bounds the metadata footprint.
// Flock works across processes; distinct source paths for the same content use
// the same lock. Shared directory permissions allow other corpus users to read
// and lock existing files without needing write access to the lock itself.
//
// The bucket is the sha256's last byte, not its first. Callers such as draino
// walk the catalog in sha256 order whenever many rows share a first_seen_at, and
// keying on the leading byte put every concurrent request in that run on the
// same lock: on 2026-11-07 all eight of draino's in-flight moves queued on one
// file, and the drain ran at concurrency one while the hot pool filled. Every
// process that moves samples must agree on this key, so deploy them together.
func lockMoveContent(ctx context.Context, root, sha string) (*os.File, error) {
	return lockMoveFile(ctx, moveContentLockName(root, sha), os.O_CREATE|os.O_RDONLY)
}

// moveContentLockName is the one place the content lock's file name is built.
// Anything that must exclude moves of a sha256 locks this file.
func moveContentLockName(root, sha string) string {
	return filepath.Join(root, movePartialPrefix+"lock-"+sha[len(sha)-2:])
}

func lockMoveSource(ctx context.Context, name string) (*os.File, error) {
	return lockMoveFile(ctx, name, os.O_RDONLY)
}

func lockMoveFile(ctx context.Context, name string, flags int) (*os.File, error) {
	f, err := os.OpenFile(name, flags, 0o660) //nolint:gosec // G302: shared corpus users must be able to read and flock lock files
	if err != nil {
		return nil, err
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			f.Close() //nolint:errcheck,gosec // abandoning an unlocked file; the flock error is what matters
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close() //nolint:errcheck,gosec // abandoning an unlocked file; the ctx error is what matters
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func publishMoveSidecar(ctx context.Context, src, dst string) (created, present bool, err error) {
	src += ProvenanceSidecarSuffix
	dst += ProvenanceSidecarSuffix
	if _, err := os.Lstat(src); err != nil {
		// An existing legacy artifact may use all NAME_MAX bytes. Its sidecar
		// cannot exist because appending the suffix exceeds NAME_MAX.
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENAMETOOLONG) {
			return false, false, nil
		}
		return false, false, err
	}
	expected, err := hashMoveFile(ctx, src)
	if err != nil {
		return false, true, err
	}
	// A destination that already holds a DIFFERENT sidecar is the ordinary
	// collision, not a failure: a sidecar records how THIS location was
	// acquired, so two locations of one artifact legitimately disagree. Settle
	// it before publishing, because publishMoveFile refuses to write over bytes
	// it cannot verify and would otherwise abort the move forever — 8,243
	// samples were retrying that way on 2026-09-08, each attempt re-hashing
	// both copies of the artifact.
	if dstHash, err := hashMoveFile(ctx, dst); err == nil && dstHash != expected {
		return false, true, resolveSidecarCollision(ctx, src, dst)
	}
	// No donors: only the artifact bytes are shareable. Linking two locations'
	// sidecars together would make one acquisition's history overwrite the
	// other's.
	created, err = publishMoveFile(ctx, src, dst, expected, nil)
	return created, true, err
}

// resolveSidecarCollision decides which acquisition record survives when both
// locations have one and they differ. Oldest wins: fetch.at is when the bytes
// were acquired, and the earliest record is the one that says how they first
// entered the corpus — the fact a later re-download cannot restore, where the
// newer record is reconstructible by fetching again.
//
// The loser is discarded. Keeping both would mean inventing a second sidecar
// name and teaching every reader about it, to preserve a record that is, by
// this rule, the less valuable of the two.
//
// An unreadable or undated record on either side loses to the destination:
// leaving what is already published is the reversible choice, and the move
// completes either way, which is the point.
func resolveSidecarCollision(ctx context.Context, src, dst string) error {
	srcAt, srcErr := sidecarFetchedAt(src)
	dstAt, dstErr := sidecarFetchedAt(dst)
	if srcErr != nil || dstErr != nil || srcAt.IsZero() || dstAt.IsZero() {
		slog.InfoContext(ctx, "sidecar collision: keeping the destination's record (no comparable acquisition time)",
			"src", src, "dst", dst, "src_error", srcErr, "dst_error", dstErr)
		return nil
	}
	if !srcAt.Before(dstAt) {
		slog.InfoContext(ctx, "sidecar collision: destination's record is older; keeping it",
			"src", src, "dst", dst, "src_at", srcAt, "dst_at", dstAt)
		return nil
	}
	if err := replaceSidecarFile(ctx, src, dst); err != nil {
		return fmt.Errorf("hopper: adopt older sidecar: %w", err)
	}
	slog.InfoContext(ctx, "sidecar collision: source's record is older; it replaces the destination's",
		"src", src, "dst", dst, "src_at", srcAt, "dst_at", dstAt)
	return nil
}

// sidecarFetchedAt reads one provenance record's acquisition time.
func sidecarFetchedAt(name string) (time.Time, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return time.Time{}, err
	}
	var sc Sidecar
	if err := json.Unmarshal(data, &sc); err != nil {
		return time.Time{}, err
	}
	return sc.Fetch.At, nil
}

// replaceSidecarFile atomically replaces dst with src's contents.
//
// Only a sidecar takes this path. Artifact bytes are content-addressed and
// never overwritten — a destination that hashes differently is a different
// artifact and an error — while a sidecar is metadata about one location, whose
// replacement is a decision rather than a corruption.
func replaceSidecarFile(ctx context.Context, src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, movePartialPrefix+"*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if tmpName == "" {
			return
		}
		if err := os.Remove(tmpName); err != nil {
			slog.WarnContext(ctx, "partial sidecar left behind", "tmp", tmpName, "error", err)
		}
	}()
	if err := writeSidecarTemp(tmp, data, info.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	tmpName = "" // renamed away; nothing to clean up
	return syncMoveDir(dir)
}

// writeSidecarTemp fills and durably closes the temporary file a sidecar
// replacement is staged in.
func writeSidecarTemp(tmp *os.File, data []byte, mode os.FileMode) error {
	err := tmp.Chmod(mode)
	if err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	return err
}

// publishMoveFile creates dst without clobbering an existing path. A same-device
// hard link is preferred, then a hard link to a donor already on dst's
// filesystem; failing both, the bytes are copied once into an fsynced
// temporary file and published with an atomic hard link.
//
// None of these read the sample. expected is hashed only to settle an existing
// destination that metadata cannot (see checkPublished).
func publishMoveFile(ctx context.Context, src, dst, expected string, donors []string) (bool, error) {
	info, err := os.Lstat(src)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("not a regular file: %s", src)
	}
	if err := checkPublished(ctx, info, dst, expected); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	dir := filepath.Dir(dst)
	// Group-writable on purpose: /data/samples is shared by forager, hopper,
	// and promoter through the samples group (see cmd/hopper's sharedDirMode).
	if err := os.MkdirAll(dir, 0o775); err != nil { //nolint:gosec // shared samples directory permissions are intentional
		return false, err
	}
	if err := os.Link(src, dst); err == nil {
		// The link names whatever src resolved to when it was made. Keep it only
		// if that was the inode the caller locked.
		if err := checkPublished(ctx, info, dst, expected); err != nil {
			if rmErr := os.Remove(dst); rmErr != nil {
				// The link is wrong and now unremovable: leaving it would let a
				// later move take the ErrExist path and adopt it.
				slog.ErrorContext(ctx, "cannot remove unverifiable destination link",
					"dst", dst, "error", rmErr)
			} else if syncErr := syncMoveDir(dir); syncErr != nil {
				slog.WarnContext(ctx, "destination dir sync failed after removing bad link",
					"dir", dir, "error", syncErr)
			}
			return false, err
		}
		if err := syncMoveDir(dir); err != nil {
			return true, err
		}
		return true, nil
	} else if errors.Is(err, os.ErrExist) {
		return false, checkPublished(ctx, info, dst, expected)
	} else if !moveCopyFallback(err) {
		return false, err
	}

	// src is on another filesystem, which is the ordinary case for a move
	// between pools. Before copying, look for a copy already on this one.
	for _, donor := range donors {
		created, err := publishMoveLink(ctx, donor, dst, info.Size(), dir)
		if created {
			return true, err
		}
		if errors.Is(err, errDestinationPoisoned) {
			return false, err
		}
		if err != nil {
			slog.DebugContext(ctx, "donor link not used", "donor", donor, "dst", dst, "error", err)
		}
	}

	tmp, err := os.CreateTemp(dir, movePartialPrefix+"*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	defer func() {
		if tmpName == "" {
			return
		}
		if err := os.Remove(tmpName); err != nil {
			slog.WarnContext(ctx, "partial copy left behind", "tmp", tmpName, "error", err)
			return
		}
		if err := syncMoveDir(dir); err != nil {
			slog.WarnContext(ctx, "destination dir sync failed after discarding partial copy",
				"dir", dir, "error", err)
		}
	}()
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		tmp.Close() //nolint:errcheck,gosec // abandoning the partial copy, which the defer removes
		return false, err
	}

	in, err := os.Open(src)
	if err != nil {
		tmp.Close() //nolint:errcheck,gosec // abandoning the partial copy, which the defer removes
		return false, err
	}
	start := time.Now()
	n, copyErr := copyMoveFile(ctx, tmp, in)
	closeInErr := in.Close()
	if copyErr == nil {
		copyErr = closeInErr
	}
	if copyErr == nil && n != info.Size() {
		copyErr = fmt.Errorf("copied %d of %d bytes from %s", n, info.Size(), src)
	}
	if copyErr == nil {
		copyErr = os.Chtimes(tmpName, info.ModTime(), info.ModTime())
	}
	if copyErr == nil {
		copyErr = tmp.Sync()
	}
	closeErr := tmp.Close()
	if copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		return false, copyErr
	}
	slog.DebugContext(ctx, "move copied sample", "src", src, "dst", dst,
		"bytes", n, "elapsed", time.Since(start))
	if err := os.Link(tmpName, dst); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, checkPublished(ctx, info, dst, expected)
		}
		return false, err
	}
	if err := os.Remove(tmpName); err != nil {
		return true, err
	}
	tmpName = ""
	if err := syncMoveDir(dir); err != nil {
		return true, err
	}
	return true, nil
}

// checkPublished reports whether dst already holds the bytes of src, the
// locked source: nil if it does, an error wrapping os.ErrNotExist if dst is
// absent, and any other error if it holds something else.
//
// The same inode proves it and a different size disproves it, so dst is read
// only in the case between: a separate file of the same size, which is a retry
// finding its own earlier copy or a collision with an unrelated sample.
func checkPublished(ctx context.Context, src os.FileInfo, dst, expected string) error {
	info, err := os.Lstat(dst)
	if err != nil {
		return err
	}
	switch {
	case !info.Mode().IsRegular():
		return fmt.Errorf("not a regular file: %s", dst)
	case os.SameFile(src, info):
		return nil
	case info.Size() != src.Size():
		return fmt.Errorf("size %d, want %d: %s", info.Size(), src.Size(), dst)
	}
	return verifyMoveFile(ctx, dst, expected)
}

// moveCopyRound bounds one copy_file_range round, so a cancelled move stops
// between rounds rather than after the whole file. It is a multiple of every
// ZFS recordsize, which keeps each round eligible for block cloning.
const moveCopyRound = 64 << 20

// copyMoveFile copies src into dst. Both are *os.File, so io.CopyN hands each
// round to copy_file_range(2) where the kernel has it. Within one ZFS pool
// that clones block pointers instead of reading and rewriting the bytes —
// moving a sample between pool datasets costs metadata, not a read and a write
// of the file — and elsewhere the kernel copies without a trip through user
// space. Other platforms fall back to an ordinary read/write copy.
func copyMoveFile(ctx context.Context, dst, src *os.File) (int64, error) {
	var copied int64
	for {
		if err := ctx.Err(); err != nil {
			return copied, err
		}
		n, err := io.CopyN(dst, src, moveCopyRound)
		copied += n
		if errors.Is(err, io.EOF) {
			return copied, nil
		}
		if err != nil {
			return copied, err
		}
	}
}

// DedupeResult reports what one sample's dedupe pass did.
type DedupeResult struct {
	Removed    int   // total physical and obsolete locations retired
	Obsolete   int   // retired locations whose source file was already absent
	Unresolved int   // samples lacking an unambiguous classified survivor
	Linked     int   // redundant copies collapsed onto a survivor's inode
	Skipped    int   // copies left alone (missing, unverifiable, already shared)
	BytesSaved int64 // sum of the collapsed copies' sizes
}

// LinkDuplicateLocations collapses a sample's duplicate on-disk copies onto one
// inode per filesystem, so N recorded observations of the same bytes cost one
// copy of them instead of N.
//
// It touches only the filesystem. sample_locations is deliberately left alone:
// every path still resolves to the same bytes afterwards, so the catalog was
// never wrong and needs no update. That is what makes this safe to interrupt at
// any point and safe to run repeatedly — a second pass finds the inodes already
// shared and does nothing.
//
// Two rules keep it from destroying data:
//
//   - A victim is hashed before it is replaced. The catalog says it holds this
//     sha; if it does not, it holds something nobody has a record of, and
//     overwriting it would lose that silently. Such a copy is skipped, not
//     replaced.
//   - The survivor is hashed through an open descriptor, and every link made
//     from it is checked to be that same inode before it replaces anything.
//     Hashing a path and then linking the path would leave a window in which
//     the survivor is renamed away and an unverified inode takes its place.
//
// Replacement is link-to-temp then rename, never unlink-then-link: rename is
// atomic, so a victim's path resolves to a complete file at every instant, and
// a crash mid-sweep leaves a walker-ignored temp file rather than a hole.
//
// dryRun reports what would be collapsed without hashing anything, so it is
// cheap but proves only that the copies are distinct inodes on one filesystem.
func LinkDuplicateLocations(ctx context.Context, dataRoot, sha string, rels []string, dryRun bool) (DedupeResult, error) {
	return linkDuplicateLocations(ctx, dataRoot, sha, rels, LocationDedupeOptions{DryRun: dryRun, Verify: true})
}

func linkDuplicateLocations(ctx context.Context, dataRoot, sha string, rels []string, opts LocationDedupeOptions) (DedupeResult, error) {
	dryRun := opts.DryRun
	var result DedupeResult
	if dataRoot == "" {
		return result, errors.New("hopper: dedupe requires a non-empty data root")
	}
	if !isLowerHexSHA256(strings.ToLower(strings.TrimSpace(sha))) {
		return result, fmt.Errorf("hopper: invalid sha256 %q", sha)
	}
	if !dryRun {
		lockRoot, err := filepath.Abs(dataRoot)
		if err != nil {
			return result, err
		}
		contentLock, err := lockMoveContent(ctx, lockRoot, strings.ToLower(strings.TrimSpace(sha)))
		if err != nil {
			return result, err
		}
		defer contentLock.Close() //nolint:errcheck // closing releases the advisory lock
	}

	byDevice := map[uint64][]dedupeCandidate{}
	for _, rel := range rels {
		_, abs, err := resolveMovePath(dataRoot, rel)
		if err != nil {
			result.Skipped++
			continue
		}
		info, err := os.Lstat(abs)
		if err != nil || !info.Mode().IsRegular() {
			result.Skipped++
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			result.Skipped++
			continue
		}

		dev := uint64(st.Dev) //nolint:gosec,unconvert,nolintlint // Dev is int32 on Darwin and uint64 on Linux
		byDevice[dev] = append(byDevice[dev], dedupeCandidate{abs: abs, ino: st.Ino, size: st.Size, info: info})
	}
	for _, group := range byDevice {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		dedupeGroup(ctx, sha, group, dryRun, opts.Verify, &result)
	}
	return result, nil
}

type dedupeCandidate struct {
	info os.FileInfo
	abs  string
	ino  uint64
	size int64
}

// dedupeGroup collapses one filesystem's worth of a sample's copies. Failures
// are recorded as skips rather than errors: a sweep over millions of samples
// must not stop because one file is unreadable.
func dedupeGroup(ctx context.Context, sha string, group []dedupeCandidate, dryRun, verify bool, result *DedupeResult) {
	distinct := map[uint64]bool{}
	for _, c := range group {
		distinct[c.ino] = true
	}
	if len(distinct) < 2 {
		// One inode already backs every path here; nothing to do. This is the
		// steady state a second pass finds.
		return
	}
	// Prefer the inode that already backs the most paths: linking onto it makes
	// the fewest changes and keeps repeated sweeps stable.
	counts := map[uint64]int{}
	for _, c := range group {
		counts[c.ino]++
	}
	slices.SortStableFunc(group, func(a, b dedupeCandidate) int {
		if c := cmp.Compare(counts[b.ino], counts[a.ino]); c != 0 {
			return c
		}
		return strings.Compare(a.abs, b.abs)
	})

	if dryRun {
		for _, c := range group[1:] {
			if c.ino == group[0].ino {
				continue
			}
			result.Linked++
			result.BytesSaved += c.size
		}
		return
	}

	survivor, err := os.Open(group[0].abs)
	if err != nil {
		result.Skipped += len(group)
		return
	}
	defer survivor.Close() //nolint:errcheck // read-only descriptor
	survivorInfo, err := survivor.Stat()
	if err != nil || !sameDedupeFile(group[0].info, survivorInfo) {
		result.Skipped += len(group)
		return
	}
	survivorStat, ok := survivorInfo.Sys().(*syscall.Stat_t)
	if !ok {
		result.Skipped += len(group)
		return
	}

	if verify {
		if got, err := hashMoveReader(ctx, survivor); err != nil || got != sha {
			// The survivor is not what the catalog claims. Collapsing onto it would
			// publish these bytes over every other copy, so this group is left
			// entirely alone for a repair pass to look at.
			slog.WarnContext(ctx, "dedupe survivor does not match catalog; group skipped",
				"sha256", sha, "path", group[0].abs, "error", err)
			result.Skipped += len(group)
			return
		}
	}

	for _, victim := range group[1:] {
		if err := ctx.Err(); err != nil {
			return
		}
		if victim.ino == survivorStat.Ino {
			continue // already the same inode
		}
		saved, err := replaceWithLink(ctx, group[0].abs, victim, sha, survivorInfo, verify)
		if err != nil {
			slog.DebugContext(ctx, "dedupe copy skipped",
				"sha256", sha, "path", victim.abs, "error", err)
			result.Skipped++
			continue
		}
		if saved {
			result.Linked++
			result.BytesSaved += victim.size
		}
	}
}

// replaceWithLink points victim at survivor's inode. See LinkDuplicateLocations
// for why the victim is hashed first and why the link's identity is rechecked.
func replaceWithLink(
	ctx context.Context, survivor string, candidate dedupeCandidate, sha string,
	survivorInfo os.FileInfo, verify bool,
) (bool, error) {
	victim := candidate.abs
	current, err := os.Lstat(victim)
	if err != nil {
		return false, err
	}
	if !sameDedupeFile(candidate.info, current) || current.Size() != survivorInfo.Size() {
		return false, errors.New("dedupe file metadata changed or sizes differ")
	}
	if verify {
		if err := verifyMoveFile(ctx, victim, sha); err != nil {
			return false, fmt.Errorf("victim does not match catalog: %w", err)
		}
	}
	dir := filepath.Dir(victim)
	tmp, err := os.CreateTemp(dir, movePartialPrefix+"*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	if err := tmp.Close(); err != nil {
		return false, err
	}
	// CreateTemp made a real file; link cannot target an existing name, so drop
	// the placeholder and take the name for the link.
	if err := os.Remove(tmpName); err != nil {
		return false, err
	}
	if err := os.Link(survivor, tmpName); err != nil {
		return false, err
	}
	linkedInfo, err := os.Lstat(tmpName)
	if err != nil {
		removeMoveFileBestEffort(ctx, tmpName)
		return false, err
	}
	if !sameDedupeFile(survivorInfo, linkedInfo) {
		removeMoveFileBestEffort(ctx, tmpName)
		return false, errors.New("survivor changed during dedupe")
	}

	current, err = os.Lstat(victim)
	if err != nil || !sameDedupeFile(candidate.info, current) {
		removeMoveFileBestEffort(ctx, tmpName)
		return false, errors.New("dedupe victim changed before replacement")
	}
	if err := os.Rename(tmpName, victim); err != nil {
		removeMoveFileBestEffort(ctx, tmpName)
		return false, err
	}
	if err := syncMoveDir(dir); err != nil {
		slog.WarnContext(ctx, "dedupe dir sync failed", "dir", dir, "error", err)
	}
	return true, nil
}

func removeMoveFileBestEffort(ctx context.Context, name string) {
	if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.WarnContext(ctx, "dedupe temp left behind", "tmp", name, "error", err)
	}
}

// hashMoveReader hashes from an already-open descriptor, so the bytes hashed
// are the inode held open rather than whatever a path resolves to later.
func hashMoveReader(ctx context.Context, f *os.File) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	if err := copyMoveContext(ctx, h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// maxMoveDonors bounds how many candidate copies one move will try. Hitting it
// just means the copy fallback runs, which is what would have happened anyway.
const maxMoveDonors = 4

// errDestinationPoisoned reports that dst holds a link that failed its check
// and could not be removed. The move must abort: leaving it would let a later
// move take publishMoveFile's ErrExist path and adopt it as genuine.
var errDestinationPoisoned = errors.New("hopper: destination holds unverifiable bytes")

// publishMoveLink publishes dst as a hard link to donor, keeping it only if
// what appears there is a regular file of the source's size.
//
// A donor is another catalogued location of the same sha256, so it is trusted
// as the source is. The size is what can be checked without reading it, and it
// catches the realistic failure: a path whose file was replaced by another
// version after it was catalogued. The check goes through the new link, never
// the donor path, so a donor renamed away in the meantime cannot substitute an
// inode nobody looked at.
//
// A donor that fails is simply not used: the caller still holds the source and
// can copy. Only an unremovable bad link is fatal.
func publishMoveLink(ctx context.Context, donor, dst string, size int64, dir string) (bool, error) {
	if err := os.Link(donor, dst); err != nil {
		return false, err
	}
	info, err := os.Lstat(dst)
	if err == nil && (!info.Mode().IsRegular() || info.Size() != size) {
		err = fmt.Errorf("donor is not a regular file of %d bytes: %s", size, donor)
	}
	if err != nil {
		if rmErr := os.Remove(dst); rmErr != nil {
			slog.ErrorContext(ctx, "cannot remove unverifiable donor link",
				"dst", dst, "donor", donor, "error", rmErr)
			return false, errDestinationPoisoned
		}
		if syncErr := syncMoveDir(dir); syncErr != nil {
			slog.WarnContext(ctx, "destination dir sync failed after removing bad donor link",
				"dir", dir, "error", syncErr)
		}
		return false, err
	}
	if err := syncMoveDir(dir); err != nil {
		return true, err
	}
	return true, nil
}

// moveDonors lists other live top-level locations of sha that could publish
// newRel by hard link. The source and the destination themselves are excluded;
// so is anything outside the destination's pool root, because that is where a
// link can actually succeed — each pool is its own dataset, and incoming/ is on
// a different vdev entirely.
//
// The pool-root test is an optimization, not a correctness requirement. A donor
// that turns out to be on another filesystem fails with EXDEV and the copy
// happens as before, so a future layout change degrades performance rather than
// producing a wrong result.
//
// A lookup failure returns no donors rather than an error: publishing by copy
// is always correct, and a move must not fail because an optimization could not
// find its inputs.
//
// Both the pool restriction and the count are asked of the database rather than
// applied to everything it can return. A sha's fan-out is savagely skewed — p50
// is 1 location, the empty file sits in ~7.2M — so a form proportional to it
// means minutes per move on exactly the tiny ubiquitous files a hot-pool drain
// has the most of. A couple more than maxMoveDonors are fetched because the two
// paths selectMoveDonors excludes may be among the first returned.
func moveDonors(ctx context.Context, cat MoveCatalog, root, sha, oldRel, newRel string) []string {
	pool, _, ok := strings.Cut(newRel, "/")
	if !ok {
		return nil
	}
	locs, err := cat.DonorLocationsForSHA(ctx, sha, pool, maxMoveDonors+2)
	if err != nil {
		slog.DebugContext(ctx, "donor lookup failed; publishing by copy",
			"sha256", sha, "error", err)
		return nil
	}
	return selectMoveDonors(locs, root, pool, oldRel, newRel)
}

// poolPathBounds returns the half-open byte range covering every path under
// pool's root. '/' is 0x2f, so '0' is exactly its successor and no path can
// sort between "pool/…" and "pool0".
//
// This is only equivalent to a "pool/" prefix under byte ordering, which is why
// its PG caller pins the comparison (and idx_sl_donor) to COLLATE "C": the
// database's en_US.UTF-8 ignores punctuation at primary strength, so there
// "pending/a" sorts after "pending0" and the range would exclude the whole pool
// it names. SQLite's default BINARY collation is already byte ordering.
func poolPathBounds(pool string) (lo, hi string) {
	return pool + "/", pool + "0"
}

// selectMoveDonors is the pure half of moveDonors: which of a sample's known
// locations are worth trying as link sources for a destination in pool.
func selectMoveDonors(locs []*SampleLocation, root, pool, oldRel, newRel string) []string {
	donors := make([]string, 0, maxMoveDonors)
	for _, loc := range locs {
		if len(donors) >= maxMoveDonors {
			break
		}
		if loc.Path == oldRel || loc.Path == newRel {
			continue
		}
		if donorPool, _, ok := strings.Cut(loc.Path, "/"); !ok || donorPool != pool {
			continue
		}
		_, abs, err := resolveMovePath(root, loc.Path)
		if err != nil {
			continue
		}
		donors = append(donors, abs)
	}
	return donors
}

func moveCopyFallback(err error) bool {
	return errors.Is(err, syscall.EXDEV) || errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EMLINK)
}

func copyMoveContext(ctx context.Context, dst io.Writer, src io.Reader) error {
	buf := make([]byte, 1024*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			m, writeErr := dst.Write(buf[:n])
			if writeErr != nil {
				return writeErr
			}
			if m != n {
				return io.ErrShortWrite
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

// hashMoveFile hashes name in 1 MiB reads, stopping when ctx is cancelled. The
// large reads matter on a busy pool: each one fetches several records at once,
// where io.Copy's 32 KiB reads wait out the disk queue once per record.
func hashMoveFile(ctx context.Context, name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck // read-only handle
	return hashMoveReader(ctx, f)
}

// sameDedupeFile checks identity and observable in-place changes without
// reading sample bytes. Equal metadata is not a fresh content hash.
func sameDedupeFile(before, after os.FileInfo) bool {
	return before != nil && after != nil && after.Mode().IsRegular() &&
		os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

func checkMoveDestination(ctx context.Context, name, sha string, verify bool) (os.FileInfo, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", name)
	}
	if verify {
		if err := verifyMoveFile(ctx, name, sha); err != nil {
			return nil, err
		}
	}
	return info, nil
}

func verifyMoveFile(ctx context.Context, name, expected string) error {
	got, err := hashMoveFile(ctx, name)
	if err != nil {
		return err
	}
	if got != expected {
		return fmt.Errorf("sha256 %s, want %s: %s", got, expected, name)
	}
	return nil
}

// rollbackMoveDestination removes whatever this move published, returning nil
// when the destination is clean again.
//
// It reported the opposite until 2026-09-08: with nothing to remove it returned
// a non-nil error, so the one caller that reads the result as "did rollback
// fail" logged an ERROR for every rollback that worked. That was 637,441 lines
// in 6.6 hours, all of them describing a partial copy that did not exist, while
// the failure that actually stopped the move went unlogged. An error return
// means the destination still holds something.
func rollbackMoveDestination(dst string, artifact, sidecar bool) error {
	var errs []error
	if sidecar {
		if err := removeMoveFile(dst + ProvenanceSidecarSuffix); err != nil {
			errs = append(errs, err)
		}
	}
	if artifact {
		if err := removeMoveFile(dst); err != nil {
			errs = append(errs, err)
		}
	}
	if artifact || sidecar {
		if err := syncMoveDir(filepath.Dir(dst)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func removeMoveFile(name string) error {
	if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func syncMoveDir(name string) error {
	dir, err := os.Open(name)
	if err != nil {
		return err
	}
	defer dir.Close() //nolint:errcheck // fsync result is authoritative
	return dir.Sync()
}

func pruneMoveParents(dir, stop string) {
	stop = filepath.Clean(stop)
	for dir = filepath.Clean(dir); dir != stop; dir = filepath.Dir(dir) {
		if dir == "." || dir == string(filepath.Separator) || !strings.HasPrefix(dir, stop+string(filepath.Separator)) {
			return
		}
		if err := os.Remove(dir); err != nil {
			return
		}
	}
}
