package main

// triagewrite.go serves the two authoritative writes a triage consumer makes
// that were not already an endpoint: the reports row that drains a queue, and
// the cleave verdict written back after a re-scan.
//
// They exist so a scan host needs no database credential at all. Everything
// else it does already went through this API — bytes via /v1/files, rulings via
// /v1/triage/rulings, corroboration via /v1/sightings — and these two were the
// remainder, reached over a direct Postgres connection because there was
// nowhere else to send them.
//
// Both are writes, so both live behind the read-only refusal on a replica: a
// consumer reads its work from a serve-replica instance and sends these to the
// primary, which is the same split prism has used for /v1/work/rescan.

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/atomdrift-project/hopper"
)

// maxTriageWriteBody bounds a report body. A report is a short line of
// provenance ("judgement=confirmed verdict_before=good conf=70→70"), so this is
// three orders of magnitude of headroom rather than a real limit.
const maxTriageWriteBody = 64 << 10

// maxCleaveResultBody bounds a written-back cleave envelope. It is the archive
// member tree, which for a large package runs to megabytes; this matches the
// ceiling the ingestion path already accepts for the same document.
const maxCleaveResultBody = maxResultBodyBytes

type reportRequest struct {
	EvidenceKey string `json:"evidence_key"`
	SHA256      string `json:"sha256"`
	Type        string `json:"type"`
	Provider    string `json:"provider"`
	Content     string `json:"content"`
}

// handleReport records one reports row. POST /v1/triage/reports.
//
// This is a queue's DRAIN, which is why the type matters more than it looks: a
// review or -stale selector anti-joins on a report whose type is the queue's
// own name, so a row filed under the wrong type drains nothing and the sample
// churns through every cooldown forever. The handler cannot reject an unknown
// type — "re", "gap" and "fpr" are other producers' and the set is open — but it
// warns on one it does not recognize, so a typo shows up in the logs on the
// first write rather than as an unexplained backlog weeks later.
func (s *apiServer) handleReport(w http.ResponseWriter, r *http.Request) {
	if s.results == nil {
		writeRetryable(w, retryAfterStarting, "starting", "Starting.")
		return
	}

	var req reportRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxTriageWriteBody+1)).Decode(&req); err != nil {
		slog.WarnContext(r.Context(), "report rejected: invalid json", "remote", r.RemoteAddr, "error", err)
		v1Error(w, http.StatusBadRequest, "invalid_json", "Invalid json.")
		return
	}

	sha := strings.ToLower(strings.TrimSpace(req.SHA256))
	if !validSHA256(sha) {
		v1Error(w, http.StatusBadRequest, "invalid_sha256", "Invalid sha256.")
		return
	}
	reportType := strings.TrimSpace(req.Type)
	if reportType == "gauntlet" && !validSHA256(req.EvidenceKey) {
		v1Error(w, http.StatusBadRequest, "missing_evidence_key", "Gauntlet evidence_key is required.")
		return
	}
	if reportType == "" {
		// An empty type is never a drain: it anti-joins nothing, so the write
		// would "succeed" and the sample would resurface indefinitely.
		v1Error(w, http.StatusBadRequest, "type_is_required", "Type is required.")
		return
	}
	if !triageKnown(reportType) && reportType != hopper.ReportTypeMissing {
		slog.WarnContext(r.Context(), "report type is not a registered queue or a known marker",
			"type", reportType, "sha256", sha, "remote", r.RemoteAddr)
	}

	// Detached from the request, like every other write here: a caller that
	// hangs up must not abort a drain half-written, or the sample silently
	// re-selects forever.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), apiQueryTimeout)
	defer cancel()

	s.fileReport(ctx, w, r, sha, reportType, &req)
}

type cleaveResultRequest struct {
	SHA256 string          `json:"sha256"`
	Result json.RawMessage `json:"result"`
}

// handleCleaveResult answers a triage consumer's re-scanned cleave verdict.
// POST /api/cleave-result. The envelope is not written: the file is queued for
// a whole scan instead (see rescanForCleave), and the answer says whether it
// was "queued" or left "unchanged".
func (s *apiServer) handleCleaveResult(w http.ResponseWriter, r *http.Request) {
	if s.results == nil {
		writeRetryable(w, retryAfterStarting, "starting", "Starting.")
		return
	}

	body := io.LimitReader(r.Body, maxCleaveResultBody+1)
	var req cleaveResultRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		slog.WarnContext(r.Context(), "cleave result rejected: invalid json", "remote", r.RemoteAddr, "error", err)
		v1Error(w, http.StatusBadRequest, "invalid_json", "Invalid json.")
		return
	}

	sha := strings.ToLower(strings.TrimSpace(req.SHA256))
	if !validSHA256(sha) {
		v1Error(w, http.StatusBadRequest, "invalid_sha256", "Invalid sha256.")
		return
	}
	if len(req.Result) == 0 {
		// Refused: a caller that forgot to attach its scan has sent nothing to
		// act on, and must be told so rather than see a rescan queued.
		v1Error(w, http.StatusBadRequest, "result_is_required", "Result is required.")
		return
	}

	// resultStoreTimeout and a detached context, matching /v1/work/result: this is
	// the same document written to the same column, and a disconnect must not
	// abort it partway.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), resultStoreTimeout)
	defer cancel()
	s.rescanForCleave(ctx, w, sha, r.RemoteAddr)
}
