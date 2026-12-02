package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Enumeration finds the files a pass must consider, reading as little as it
// can. The walk itself is metadata: one directory listing per directory and
// one lstat per file, which on the sample pools is served from the metadata
// vdev rather than the disks holding the bytes. A file the hash cache knows
// (same device, inode, size and mtime) is passed on without being opened. Only
// a file the cache has never seen is read, by postdoc, to learn whether it is
// a sample at all; those are batched so one postdoc run classifies many.
//
// Before this, every pass had cleave read every byte of every file to learn
// its type: about 50 files a second on the HDD pools, so a full pass over the
// corpus took days and no reconcile ever finished between restarts. A
// metadata walk of the same pools runs at tens of thousands of files a second.

// labeledPath is one file a walk found.
type labeledPath struct {
	path  string
	label string
	info  fs.FileInfo // from the walk's lstat; nil makes hashFile stat the path
	// fileType is postdoc's type for a file it classified; empty for a file
	// the cache already knew, whose stored row carries its type.
	fileType string
	// sha256 is the cached digest when the hash cache knew the file, with
	// inserted its record of whether the sample row exists. Carried so the
	// cache, which answers inserted files from SQLite, is asked once per file.
	sha256   string
	inserted bool
}

// sidecarSuffix names forager's per-artifact provenance sidecars (mirrors
// forager.SidecarSuffix; hopper sits below forager in the module graph and
// cannot import it). The sidecars live next to samples but are metadata, not
// samples, so enumeration skips them rather than ingesting one as a sample.
const sidecarSuffix = ".forage.json"

func isSidecarPath(path string) bool {
	return strings.HasSuffix(path, sidecarSuffix)
}

// stagingDirName is the subdirectory cooperating writers (forager, hopper
// uploads) use to assemble an artifact before atomically renaming the finished
// file into the sample tree. The walk never descends into one: a scratch file
// caught mid-write, or in the window before its rename/cleanup, would
// otherwise be ingested as a sample and leave a DB row pointing at a path that
// vanishes when the rename runs. Keep in sync with forager's stagingSubdir.
const stagingDirName = ".tmp"

// legacyUnpkgScratchSuffix matches the pre-staging scratch name forager wrote
// directly into the sample dir for unpkg-reconstructed tarballs. A forager that
// predates the staging-dir change still produces these, so skip them by name
// too until every forager is redeployed.
const legacyUnpkgScratchSuffix = "-unpkg-tmp.tgz"

// legacyPartialScratchPrefix matches the pre-staging vendor-fetch scratch name
// forager used directly in the host directory. Keep this guard for stale files
// left by an older forager or a crashed download; current forager stages these
// under .tmp instead.
const legacyPartialScratchPrefix = ".partial-"

// movePartialPrefixes name unpublished destination files left by interrupted
// cross-filesystem moves. Keep the old Draino prefix during the transition so
// stale recovery residue is never ingested as a distinct sample.
var movePartialPrefixes = []string{".hopper-move-", ".draino-"}

// isStagingPath reports whether path is a transient artifact that enumeration
// must not ingest: anything inside a stagingDirName component, or a known
// writer's temporary file sitting beside real samples.
func isStagingPath(path string) bool {
	if strings.HasSuffix(path, legacyUnpkgScratchSuffix) {
		return true
	}
	if strings.HasPrefix(filepath.Base(path), legacyPartialScratchPrefix) {
		return true
	}
	for _, prefix := range movePartialPrefixes {
		if strings.HasPrefix(filepath.Base(path), prefix) {
			return true
		}
	}
	// Match stagingDirName as a whole path component, not a substring, so a
	// legitimately-named file like "foo.tmp.tgz" is not skipped.
	return slices.Contains(strings.Split(path, string(filepath.Separator)), stagingDirName)
}

// notASample reports whether a file the walk finds is known not to be a
// sample by its name alone: a writer's metadata or scratch, or a reviewer's
// marker. Such files are never classified, so one that vanishes mid-walk, as
// forager's in-flight downloads do, cannot trouble a classify run.
func notASample(path string) bool {
	name := filepath.Base(path)
	return isSidecarPath(path) || isDatasetMetadataPath(path) || isStagingPath(path) ||
		isMarkerFile(name) || isForagerSidecar(name) || isForagerTemp(name)
}

// enumerationStream carries both streamed paths and the authoritative completion
// status. Closing the paths channel says only that no more records are coming;
// callers must also receive a nil error from done before using the walk to infer
// absence.
type enumerationStream struct {
	started time.Time // when the listing began: what it lists is as of then or later
	paths   <-chan labeledPath
	done    <-chan error
}

// startEnumeration streams the files under dir that are, or may be, samples.
// A non-zero newerThan makes the enumeration incremental: only files modified
// at or after it are emitted. cache may be nil, in which case every file is
// classified.
func startEnumeration(ctx context.Context, dir string, newerThan time.Time, cache *hashCache) enumerationStream {
	started := time.Now()
	ch := make(chan labeledPath, 4096)
	done := make(chan error, 1)
	go func() {
		defer close(ch)
		skips, err := enumerate(ctx, dir, newerThan, cache, func(lp labeledPath) bool {
			select {
			case ch <- lp:
				return true
			case <-ctx.Done():
				return false
			}
		})
		if ctx.Err() == nil {
			setEnumerationHealth(dir, newerThan.IsZero(), err == nil)
			if err == nil {
				setWalkSkips(dir, newerThan.IsZero(), skips)
			}
		}
		if err != nil {
			slog.Warn("list files failed", "dir", dir, "error", err)
		}
		done <- err
		close(done)
	}()
	return enumerationStream{started: started, paths: ch, done: done}
}

// walkStallReport is how long a walk of one pool may run before it says so,
// and how often it repeats itself after that. A full metadata pass over the
// largest pool takes minutes; one still running after this is stuck on
// something worth naming.
const walkStallReport = 30 * time.Minute

// walkSkips counts what one enumeration skipped, by reason.
type walkSkips struct {
	unreadable   int64 // entries the walk could not list or stat
	unclassified int64 // files in batches postdoc failed to classify
	nonUTF8      int64 // files whose path is not UTF-8
}

// enumerate walks dir, emitting known files at once and unknown ones once
// postdoc has classified them. It fails only when dir itself cannot be walked
// or ctx ends. A file it cannot vouch for — an unreadable entry, a batch
// postdoc failed to classify, a path that is not UTF-8 — is skipped, counted
// in what it returns and logged, and the next walk tries it again. Skipping one does not
// mislead reconciliation, which retires an unseen path only once it is gone
// from disk.
//
// A path that is not UTF-8 is skipped before postdoc sees it: postdoc refuses
// such an argument, failing the whole batch it rides in, and the store keeps
// paths as text and refuses it anyway.
func enumerate(ctx context.Context, dir string, newerThan time.Time, cache *hashCache, emit func(labeledPath) bool) (walkSkips, error) {
	start := time.Now()
	// cleave's --newer-than compared whole seconds; keep its boundary so a file
	// written in the cutoff's second is never skipped.
	newerThan = newerThan.Truncate(time.Second)
	unknown := &classifier{emit: emit}
	var (
		known           int64
		skips           walkSkips
		firstUnreadable error
		firstNonUTF8    string
		current         atomic.Pointer[string]
		seen            atomic.Int64 // read by the stall report
	)

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTicker(walkStallReport)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				slog.Warn("walk still running", "dir", dir, "in", *current.Load(),
					"files", seen.Load(), "elapsed", time.Since(start).Round(time.Second))
			case <-stop:
				return
			}
		}
	}()
	current.Store(&dir)

	unreadableEntry := func(path string, err error) {
		skips.unreadable++
		if firstUnreadable == nil {
			firstUnreadable = err
		}
		slog.Debug("unreadable walk entry", "path", path, "error", err)
	}

	walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			switch {
			case path == dir:
				return err
			case errors.Is(err, fs.ErrNotExist):
				return nil // moved by a cooperating writer mid-walk; the next walk sees its destination
			default:
				unreadableEntry(path, err)
				return nil
			}
		}
		if d.IsDir() {
			if path != dir && (d.Name() == ".git" || d.Name() == stagingDirName) {
				return filepath.SkipDir
			}
			current.Store(&path)
			return nil
		}
		if !d.Type().IsRegular() || notASample(path) {
			return nil
		}
		if !utf8.ValidString(path) {
			skips.nonUTF8++
			if firstNonUTF8 == "" {
				firstNonUTF8 = path
			}
			slog.Debug("path is not UTF-8; skipped", "path", path)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				unreadableEntry(path, err)
			}
			return nil
		}
		if !newerThan.IsZero() && info.ModTime().Before(newerThan) {
			return nil
		}
		seen.Add(1)

		lp := labeledPath{path: path, info: info}
		if cache != nil {
			dev, inode := fileStat(info)
			lp.sha256, lp.inserted, _ = cache.lookup(ctx, dev, inode, info.Size(), info.ModTime())
		}
		switch {
		case lp.sha256 != "":
			known++
		case info.Size() < minFileSize || info.Size() >= maxFileSize:
			// hashFile turns these away and counts them; classifying one
			// first would read it for nothing.
		default:
			if !unknown.add(ctx, lp) {
				return ctx.Err()
			}
			return nil
		}
		if !emit(lp) {
			return ctx.Err()
		}
		return nil
	})
	if walkErr == nil {
		unknown.flush(ctx)
	}
	skips.unclassified = unknown.failed

	// A notice, not info: one line per pool per pass, and the only record of
	// how long walks take on a host that keeps notices and worse.
	slog.Log(ctx, levelNotice, "walked", "dir", dir, "files", seen.Load(), "known", known, "classified", unknown.classified,
		"samples", unknown.samples, "unrecognized", unknown.classified-unknown.samples, "unclassified", skips.unclassified,
		"unreadable", skips.unreadable, "non_utf8", skips.nonUTF8, "incremental", !newerThan.IsZero(),
		"elapsed", time.Since(start).Round(time.Millisecond))
	if skips.unreadable > 0 {
		slog.Warn("entries skipped: unreadable", "dir", dir, "entries", skips.unreadable, "first", firstUnreadable)
	}
	if skips.nonUTF8 > 0 {
		// Renaming such a file to UTF-8 lets the next walk ingest it.
		slog.Warn("files skipped: path is not UTF-8", "dir", dir, "files", skips.nonUTF8, "first", firstNonUTF8)
	}
	return skips, walkErr
}

// classifyBatch is how many unknown files one postdoc run classifies: enough to
// amortize its start (a fraction of a second), few enough that a failed run
// costs little and its argv stays far inside ARG_MAX.
const classifyBatch = 256

// classifier gathers files the hash cache does not know and emits those
// postdoc recognizes as samples, a batch at a time.
type classifier struct {
	emit                        func(labeledPath) bool
	batch                       []labeledPath
	classified, samples, failed int64 // failed: files in batches postdoc could not classify
}

// add queues lp, classifying the batch once it is full. It reports false when
// the consumer has gone away.
func (c *classifier) add(ctx context.Context, lp labeledPath) bool {
	c.batch = append(c.batch, lp)
	if len(c.batch) < classifyBatch {
		return true
	}
	return c.flush(ctx)
}

// flush classifies the queued files and emits the samples among them. A batch
// postdoc cannot classify is skipped and counted; the next walk retries it.
func (c *classifier) flush(ctx context.Context) bool {
	if len(c.batch) == 0 {
		return true
	}
	defer func() { c.batch = c.batch[:0] }()
	paths := make([]string, len(c.batch))
	for i, lp := range c.batch {
		paths[i] = lp.path
	}
	types, err := classifyFiles(ctx, paths)
	if err != nil {
		if ctx.Err() != nil {
			return false
		}
		c.failed += int64(len(paths))
		slog.Warn("classify failed; these files wait for the next walk",
			"files", len(paths), "first", paths[0], "error", err)
		return true
	}
	c.classified += int64(len(c.batch))
	for _, lp := range c.batch {
		t, ok := types[lp.path]
		if !ok {
			continue // not a sample
		}
		c.samples++
		lp.fileType = t
		if !c.emit(lp) {
			return false
		}
	}
	return true
}

// postdocBinary is the path (or name, for $PATH lookup) of the postdoc binary
// that classifies files. Set by the load command's --postdoc flag.
var postdocBinary = "postdoc"

// classifyTimeout bounds one postdoc run. It reads every file it is given, so
// the bound is generous: a run past it is wedged, not slow.
const classifyTimeout = 30 * time.Minute

// classifyFiles reports the type of each path postdoc recognizes as a sample;
// a path absent from the result is not one. Tests replace it.
var classifyFiles = postdocClassify

// postdocClassify runs `postdoc iter-files` over paths. Its output is one JSON
// object per recognized file, a few hundred bytes each, so it is read whole.
func postdocClassify(ctx context.Context, paths []string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, classifyTimeout)
	defer cancel()
	args := append([]string{"iter-files", "--"}, paths...)
	cmd := exec.CommandContext(ctx, postdocBinary, args...)
	// A run outlives an abrupt hopper death only as long as its batch takes.
	dieWithParent(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("postdoc iter-files: %w", err)
	}
	// Its reads count against the workers' memory budget, not the master's
	// protected floor (see workercgroup.go).
	moveToWorkerCgroup(cmd.Process.Pid)
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("postdoc iter-files: %w (stderr: %s)", err, tailBytes(stderr.Bytes(), 2048))
	}
	types := make(map[string]string, len(paths))
	for line := range bytes.Lines(stdout.Bytes()) {
		var rec struct {
			Path string `json:"path"`
			Type string `json:"type"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("postdoc iter-files: decode %q: %w", tailBytes(line, 256), err)
		}
		types[rec.Path] = rec.Type
	}
	return types, nil
}

// tailBytes returns the last n bytes of b as a string, or all of b if
// shorter. Used to truncate captured subprocess output for log lines.
func tailBytes(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[len(b)-n:])
}
