package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// handleClamAVSnapshot receives one release header followed by validated rows
// from Forager. EOF is accepted only after the declared number of rows.
func (s *apiServer) handleClamAVSnapshot(w http.ResponseWriter, r *http.Request) {
	if s.results == nil {
		writeRetryable(w, retryAfterStarting, "starting", "Starting.")
		return
	}
	const maxBytes = 256 << 20
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	var header struct {
		PublishedAt time.Time `json:"published_at"`
		Count       int64     `json:"count"`
	}
	if err := decoder.Decode(&header); err != nil || header.Count <= 0 ||
		header.PublishedAt.IsZero() || header.PublishedAt.After(time.Now().Add(time.Hour)) {
		v1Error(w, http.StatusBadRequest, "invalid_snapshot", "Expected a ClamAV snapshot date and positive hash count.")
		return
	}
	var seen int64
	var rejected bool
	rows := pgx.CopyFromFunc(func() ([]any, error) {
		var row struct {
			SHA256 string `json:"sha256"`
			Claim  string `json:"claim"`
			Note   string `json:"note"`
		}
		err := decoder.Decode(&row)
		if errors.Is(err, io.EOF) && seen == header.Count {
			return nil, nil
		}
		seen++
		if err != nil || seen > header.Count || !validSHA256(row.SHA256) ||
			(row.Claim != "malicious" && row.Claim != "suspicious" && row.Claim != "informational") ||
			row.Note == "" || strings.ContainsRune(row.Note, 0) || len(row.Note) > 16<<10 {
			rejected = true
			return nil, fmt.Errorf("invalid ClamAV snapshot record %d", seen)
		}
		return []any{row.SHA256, row.Claim, row.Note}, nil
	})
	changed, err := s.results.ReplaceClamAV(r.Context(), header.PublishedAt, rows)
	if err != nil {
		slog.WarnContext(r.Context(), "ClamAV snapshot rejected", "rows", seen, "error", err)
		if rejected {
			v1Error(w, http.StatusBadRequest, "invalid_snapshot", "The ClamAV snapshot is malformed or incomplete.")
			return
		}
		v1Error(w, http.StatusInternalServerError, "snapshot_failed", "The ClamAV snapshot was not activated.")
		return
	}
	v1WriteJSON(w, http.StatusOK, map[string]int64{"changed": changed, "hashes": seen})
}
