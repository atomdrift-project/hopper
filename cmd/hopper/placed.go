package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

// placed.go is how a collector that shares hopper's data root says it has put
// files there, so they are catalogued and queued now instead of when the walk
// next reaches them.
//
//	POST /v1/intake/placed  {"path": ["incoming/forager/...", ...]} → {"recorded", "new", "skipped"}
//
// The request carries names and nothing else. hopper reads each file and the
// sidecar beside it exactly as the walk does, so neither a digest nor a label
// is ever taken on the caller's word, and both ways in write the same row.

const (
	// maxPlacedBatch is one insert batch, for the reason loadBatchSize gives.
	maxPlacedBatch = loadBatchSize
	// maxPlacedBody holds that many paths of the longest length a filesystem
	// allows.
	maxPlacedBody = maxPlacedBatch * 4200
	// placedSource is the locations.source of a file recorded this way. The
	// walk keeps it when it later finds the file.
	placedSource = "forager"
)

type placedRequest struct {
	Path []string `json:"path"` // relative to the data root, slash-separated
}

type placedResponse struct {
	Recorded int   `json:"recorded"` // files catalogued, whether or not hopper knew them
	New      int64 `json:"new"`      // of those, bytes hopper had never seen
	Skipped  int   `json:"skipped"`  // not there, not a sample, or unreadable; the log says which
}

// handlePlaced records files a collector has finished writing under
// incoming/forager. One bad path is skipped rather than refusing the batch, as
// /v1/intake/held does, so it cannot hold up the files beside it.
//
// Posting again is harmless, so a collector can retry until it hears back, and
// a retry is cheap: the hash cache remembers what the first try read. The walk
// shares that cache, so it does not read these files again either.
func (s *apiServer) handlePlaced(w http.ResponseWriter, r *http.Request) {
	if s.results == nil {
		writeRetryable(w, retryAfterStarting, "starting", "Starting.")
		return
	}
	var req placedRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxPlacedBody)).Decode(&req); err != nil {
		slog.WarnContext(r.Context(), "placed rejected: invalid json", "remote", r.RemoteAddr, "error", err)
		v1Error(w, http.StatusBadRequest, "invalid_json", "Invalid json.")
		return
	}
	if len(req.Path) > maxPlacedBatch {
		slog.WarnContext(r.Context(), "placed rejected: too many paths",
			"remote", r.RemoteAddr, "count", len(req.Path), "max", maxPlacedBatch)
		v1Error(w, http.StatusRequestEntityTooLarge, "too_many_paths",
			fmt.Sprintf("At most %d paths per request.", maxPlacedBatch), "max", maxPlacedBatch)
		return
	}
	// One batch is read at a time. A client that timed out on a huge file and
	// tried again waits for the first read instead of starting a second.
	if err := acquireSlot(r.Context(), s.placedSem); err != nil {
		if errors.Is(err, errSaturated) {
			recordLoadShed(r.Context(), "placed")
		}
		writeRetryable(w, retryAfterBusy, "busy_placed_files", "Busy: reading other placed files.")
		return
	}
	if s.placedSem != nil {
		defer func() { <-s.placedSem }()
	}

	start := time.Now()
	samples := make([]*hopper.Sample, 0, len(req.Path))
	for _, rel := range req.Path {
		if r.Context().Err() != nil {
			break // the caller is gone; record what has been read
		}
		sample, err := s.placedSample(r.Context(), rel)
		if err != nil {
			// A file already moved on, or too small to classify, is ordinary.
			level := slog.LevelWarn
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, errTooSmall) {
				level = slog.LevelDebug
			}
			slog.Log(r.Context(), level, "placed file skipped", "path", snippet([]byte(rel), 512), "error", err)
			continue
		}
		samples = append(samples, sample)
	}

	// Detached: a caller that hangs up must not waste the files already read.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), uploadStoreTimeout)
	defer cancel()
	var got store.Ingested
	if len(samples) > 0 {
		err := retryDBAccessNoValue(ctx, "placed files insert", samples[0].SHA256, func(ctx context.Context) error {
			var err error
			got, err = ingest(ctx, s.results, samples, store.QueueNew)
			return err
		})
		if err != nil {
			s.progress.recordInsertFailure(int64(len(samples)), err)
			slog.ErrorContext(ctx, "placed: insert failed", "files", len(samples), "error", err, "remote", r.RemoteAddr)
			v1Error(w, http.StatusInternalServerError, "server_error", "Server error.")
			return
		}
	}
	resp := placedResponse{Recorded: len(samples), New: got.New, Skipped: len(req.Path) - len(samples)}
	slog.InfoContext(ctx, "placed files recorded", "received", len(req.Path), "recorded", resp.Recorded,
		"new", resp.New, "queued", got.Queued, "skipped", resp.Skipped,
		"elapsed", time.Since(start).Round(time.Millisecond), "remote", r.RemoteAddr)
	writeTriageJSON(w, resp)
}

// placedSample reads the file at rel as the walk would. It answers only for a
// regular file under incoming/forager, reached without following a symlink, so
// a caller can neither file something from a labelled pool nor have hopper read
// outside the data root.
func (s *apiServer) placedSample(ctx context.Context, rel string) (*hopper.Sample, error) {
	if !strings.HasPrefix(rel, uploadDirForager+"/") || path.Clean(rel) != rel ||
		!utf8.ValidString(rel) || strings.ContainsRune(rel, 0) {
		return nil, errors.New("not a clean path under " + uploadDirForager)
	}
	abs := filepath.Join(s.dataRoot, filepath.FromSlash(rel))
	if notASample(abs) {
		return nil, errors.New("named as metadata or staging, not a sample")
	}
	root, err := filepath.EvalSymlinks(s.dataRoot)
	if err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	if resolved != filepath.Join(root, filepath.FromSlash(rel)) {
		return nil, errors.New("reached through a symlink")
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	hr, err := hashFile(ctx, labeledPath{path: abs, label: "unknown", info: info}, placedSource, s.hashes, nil)
	if err != nil {
		return nil, err
	}
	hr.sample.Path = rel
	return hr.sample, nil
}
