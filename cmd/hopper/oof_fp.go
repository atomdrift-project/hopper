package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"

	"github.com/atomdrift-project/hopper/store"
)

// maxOofFpBody bounds one oof-fp ranking request.
const maxOofFpBody = 4 << 20

// maxOofFpRows bounds the rows of one oof-fp ranking.
const maxOofFpRows = 5000

// oofFpRequest is one ranking as collimator posts it
// (scripts/triage_oof_fp.py --post).
type oofFpRequest struct {
	Source string     `json:"source"`
	Rows   []oofFpRow `json:"rows"`
}

type oofFpRow struct {
	SHA256   string  `json:"sha256"`
	Filetype string  `json:"filetype"`
	Detail   string  `json:"detail"`
	FiresAt  float64 `json:"fires_at"`
	Margin   float64 `json:"margin"`
	Rank     int     `json:"rank"`
}

// oofFpRows validates a request into the rows the store keeps.
func oofFpRows(in oofFpRequest) ([]store.OofFpRow, error) {
	switch {
	case in.Source == "" || len(in.Source) > 200:
		return nil, errors.New("source must be 1-200 characters")
	case len(in.Rows) == 0 || len(in.Rows) > maxOofFpRows:
		return nil, fmt.Errorf("rows must number 1-%d", maxOofFpRows)
	}
	rows := make([]store.OofFpRow, 0, len(in.Rows))
	ranks := make(map[int]bool, len(in.Rows))
	for i, row := range in.Rows {
		sha, err := hex.DecodeString(row.SHA256)
		switch {
		case err != nil || len(sha) != 32:
			return nil, fmt.Errorf("row %d: sha256 must be 64 hex digits", i)
		case row.Rank < 1 || row.Rank > maxOofFpRows || ranks[row.Rank]:
			return nil, fmt.Errorf("row %d: rank must be a distinct integer 1-%d", i, maxOofFpRows)
		case math.IsNaN(row.FiresAt) || math.IsInf(row.FiresAt, 0) || row.FiresAt < 0:
			return nil, fmt.Errorf("row %d: fires_at must be a non-negative finite number", i)
		case math.IsNaN(row.Margin) || math.IsInf(row.Margin, 0):
			return nil, fmt.Errorf("row %d: margin must be finite", i)
		case len(row.Filetype) > 100:
			return nil, fmt.Errorf("row %d: filetype must be at most 100 characters", i)
		case len(row.Detail) > 1000:
			return nil, fmt.Errorf("row %d: detail must be at most 1000 characters", i)
		}
		ranks[row.Rank] = true
		rows = append(rows, store.OofFpRow{
			SHA256: sha, Rank: row.Rank, FiresAt: row.FiresAt, Margin: row.Margin,
			Filetype: row.Filetype, Detail: row.Detail,
		})
	}
	return rows, nil
}

// handleOofFp replaces the out-of-fold training FP ranking: the order the
// oof-fp queue hands out good training files in.
//
//	POST /v1/intake/oof-fp  oofFpRequest → {"rows", "matched"}
//
// Posting again is harmless, so a producer can retry until it hears back.
func (s *apiServer) handleOofFp(w http.ResponseWriter, r *http.Request) {
	if s.results == nil {
		writeRetryable(w, retryAfterStarting, "starting", "Starting.")
		return
	}
	var in oofFpRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxOofFpBody))
	if err := dec.Decode(&in); err != nil {
		v1Error(w, http.StatusBadRequest, "invalid_json", "Invalid json.")
		return
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		v1Error(w, http.StatusBadRequest, "trailing_data", "One ranking per request.")
		return
	}
	rows, err := oofFpRows(in)
	if err != nil {
		v1Error(w, http.StatusBadRequest, "invalid_ranking", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), apiQueryTimeout)
	defer cancel()
	matched, err := s.results.SetOofFp(ctx, in.Source, rows)
	if err != nil {
		slog.ErrorContext(ctx, "oof-fp: store failed", "source", in.Source, "error", err, "remote", r.RemoteAddr)
		v1Error(w, http.StatusInternalServerError, "server_error", "Server error.")
		return
	}
	slog.InfoContext(ctx, "oof-fp ranking replaced", "source", in.Source,
		"rows", len(rows), "matched", matched, "remote", r.RemoteAddr)
	writeTriageJSON(w, struct {
		Rows    int `json:"rows"`
		Matched int `json:"matched"`
	}{len(rows), matched})
}
