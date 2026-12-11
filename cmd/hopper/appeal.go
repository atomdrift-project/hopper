package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// maxOIDLen bounds an organisation id.
const maxOIDLen = 64

type appealRequest struct {
	SHA256 string `json:"sha256"`
	OID    string `json:"oid"` // the appealing customer organisation
}

// validOID reports whether oid is 1 to maxOIDLen characters of
// [A-Za-z0-9._:-].
func validOID(oid string) bool {
	if oid == "" || len(oid) > maxOIDLen {
		return false
	}
	for i := range len(oid) {
		switch c := oid[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == ':', c == '-':
		default:
			return false
		}
	}
	return true
}

// handleAppeal records a customer organisation's false-positive appeal of a
// file's verdict, relayed from beamline by a scan worker.
//
//	POST /v1/triage/appeals  {"sha256", "oid"} → {"status"}
//
// status is "unanalyzed" (no such file), "cleared" (already labelled good),
// "upheld" (this organisation's appeal of the file was reviewed and the
// label stands; one review per organisation and file) or "queued" (the
// appeal is open in the appeal queue). Only "queued" writes, and repeating
// it is harmless, so a caller can retry until it hears back.
func (s *apiServer) handleAppeal(w http.ResponseWriter, r *http.Request) {
	if s.results == nil {
		writeRetryable(w, retryAfterStarting, "starting", "Starting.")
		return
	}
	var req appealRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxTriageWriteBody+1)).Decode(&req); err != nil {
		slog.WarnContext(r.Context(), "appeal rejected: invalid json", "remote", r.RemoteAddr, "error", err)
		v1Error(w, http.StatusBadRequest, "invalid_json", "Invalid json.")
		return
	}
	sha := strings.ToLower(strings.TrimSpace(req.SHA256))
	if !validSHA256(sha) {
		v1Error(w, http.StatusBadRequest, "invalid_sha256", "Invalid sha256.")
		return
	}
	if !validOID(req.OID) {
		v1Error(w, http.StatusBadRequest, "invalid_oid", "Invalid oid.")
		return
	}

	// Detached, like every other write here: a caller that hangs up must not
	// leave it unknown whether the appeal was recorded.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), apiQueryTimeout)
	defer cancel()
	start := time.Now()
	status, err := retryDBAccess(ctx, "record appeal", sha, func(ctx context.Context) (string, error) {
		return s.results.Appeal(ctx, digestOf(sha), req.OID)
	})
	if err != nil {
		slog.ErrorContext(ctx, "appeal: store failed", "sha256", sha, "oid", req.OID, "error", err, "remote", r.RemoteAddr)
		v1Error(w, http.StatusInternalServerError, "server_error", "Server error.")
		return
	}
	slog.InfoContext(ctx, "appeal answered", "sha256", sha, "oid", req.OID, "status", status,
		"ms", time.Since(start).Milliseconds(), "remote", r.RemoteAddr)
	writeTriageJSON(w, map[string]string{"status": status})
}
