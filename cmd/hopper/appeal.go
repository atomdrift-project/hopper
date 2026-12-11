package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

// maxOIDLen bounds an organisation id.
const maxOIDLen = 64

type appealRequest struct {
	SHA256 string `json:"sha256"`
	OID    string `json:"oid"`   // the appealing customer organisation
	Token  string `json:"token"` // a customer token's fingerprint: 16 lowercase hex digits
	IP     string `json:"ip"`    // a visitor to our own site's address
}

// validTokenFingerprint reports whether fp is empty or beamline's fingerprint
// of a token: the first 8 bytes of its SHA-256, as 16 lowercase hex digits.
func validTokenFingerprint(fp string) bool {
	if fp == "" {
		return true
	}
	if len(fp) != 16 {
		return false
	}
	for i := range len(fp) {
		if c := fp[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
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
//	POST /v1/triage/appeals  {"sha256", "oid", "token"?, "ip"?} → {"status"}
//
// token (a customer token's fingerprint) or ip (a visitor to our own site's
// address) says who appealed, for the operators who answer it; at most one.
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
	who := store.Appellant{OID: req.OID, Token: req.Token}
	if !validTokenFingerprint(req.Token) {
		v1Error(w, http.StatusBadRequest, "invalid_token", "Invalid token fingerprint.")
		return
	}
	if req.IP != "" {
		ip, err := netip.ParseAddr(req.IP)
		if err != nil || ip.Zone() != "" || req.Token != "" {
			v1Error(w, http.StatusBadRequest, "invalid_ip", "Invalid ip.")
			return
		}
		who.IP = ip.Unmap()
	}

	// Detached, like every other write here: a caller that hangs up must not
	// leave it unknown whether the appeal was recorded.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), apiQueryTimeout)
	defer cancel()
	start := time.Now()
	status, err := retryDBAccess(ctx, "record appeal", sha, func(ctx context.Context) (string, error) {
		return s.results.Appeal(ctx, digestOf(sha), who)
	})
	if err != nil {
		slog.ErrorContext(ctx, "appeal: store failed", "sha256", sha, "oid", req.OID, "token", req.Token, "ip", req.IP,
			"error", err, "remote", r.RemoteAddr)
		v1Error(w, http.StatusInternalServerError, "server_error", "Server error.")
		return
	}
	recordAppeal(ctx, status)
	slog.InfoContext(ctx, "appeal answered", "sha256", sha, "oid", req.OID, "token", req.Token, "ip", req.IP, "status", status,
		"ms", time.Since(start).Milliseconds(), "remote", r.RemoteAddr)
	writeTriageJSON(w, map[string]string{"status": status})
}

// handleAppealLog lists the most recent appeals, newest first, with who made
// each and what became of it, for cyclotron's /appeals page.
//
//	GET /v1/triage/appeals?limit=N  → {"appeals": [store.AppealRecord...]}
//
// A read, served by replicas too. It carries customer token fingerprints and
// visitors' addresses, which is why it is behind the API token like every
// other route and nowhere else.
func (s *apiServer) handleAppealLog(w http.ResponseWriter, r *http.Request) {
	if s.results == nil {
		writeRetryable(w, retryAfterStarting, "starting", "Starting.")
		return
	}
	limit, ok := triageLimit(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), apiQueryTimeout)
	defer cancel()
	appeals, err := s.results.AppealLog(ctx, limit)
	if err != nil {
		slog.ErrorContext(ctx, "appeal log failed", "limit", limit, "error", err)
		v1Error(w, http.StatusInternalServerError, "server_error", "Server error.")
		return
	}
	if appeals == nil {
		appeals = []store.AppealRecord{}
	}
	writeTriageJSON(w, map[string]any{"appeals": appeals})
}
