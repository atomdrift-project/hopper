package main

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/atomdrift-project/hopper/scanresult"
	"github.com/atomdrift-project/hopper/store"
)

// handleFileResult serves the full result held for exact bytes: the version 8
// body a scan of them would upload, rebuilt from the store (store.Result), so
// that a reader who wants a verdict's evidence need not analyze the file
// again. GET /v1/files/{sha256}/result. 404 with code no_result when there is
// no verdict, or none with a report.
func (s *apiServer) handleFileResult(w http.ResponseWriter, r *http.Request) {
	if s.results == nil {
		writeRetryable(w, retryAfterStarting, "starting", "Starting.")
		return
	}
	sha := r.PathValue("sha256")
	if !validSHA256(sha) {
		v1Error(w, http.StatusBadRequest, "invalid_sha256", "Invalid sha256.")
		return
	}
	digest, _ := hex.DecodeString(sha) //nolint:errcheck // validSHA256 passed
	ctx, cancel := context.WithTimeout(r.Context(), apiQueryTimeout)
	defer cancel()

	started := time.Now()
	files, err := s.results.Result(ctx, digest)
	if errors.Is(err, store.ErrNotFound) {
		v1Error(w, http.StatusNotFound, "no_result", "No full result stored for that sha256.")
		return
	}
	var body []byte
	if err == nil {
		body, err = scanresult.Encode(files)
	}
	if err != nil {
		if isClientGone(r.Context(), err) {
			return
		}
		slog.ErrorContext(ctx, "file result: rebuild failed", "sha256", sha, "error", err,
			"agent", r.UserAgent(), "remote", r.RemoteAddr)
		v1Error(w, http.StatusInternalServerError, "server_error", "Server error.")
		return
	}
	slog.InfoContext(ctx, "file result served", "sha256", sha, "files", len(files), "bytes", len(body),
		"ms", time.Since(started).Milliseconds(), "agent", r.UserAgent(), "remote", r.RemoteAddr)
	h := w.Header()
	h.Set("Content-Type", "application/x-ndjson")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("X-Content-Type-Options", "nosniff")
	// The next scan of these bytes replaces it.
	h.Set("Cache-Control", "no-store")
	if _, err := w.Write(body); err != nil {
		slog.WarnContext(ctx, "write file result failed", "sha256", sha, "error", err)
	}
}
