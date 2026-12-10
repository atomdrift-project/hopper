package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"

	"github.com/atomdrift-project/hopper/store"
)

// maxLeverageBody bounds one ranking. A row is about 200 bytes; collimator
// posts a few hundred.
const maxLeverageBody = 4 << 20

// maxLeverageRows bounds the rows of one ranking.
const maxLeverageRows = 5000

// leverageRequest is one ranking as collimator posts it
// (scripts/triage_default_leverage.py --post).
type leverageRequest struct {
	Source string        `json:"source"` // the model and default it was judged at
	Rows   []leverageRow `json:"rows"`
}

type leverageRow struct {
	SHA256  string  `json:"sha256"`
	Rank    int     `json:"rank"`
	Points  float64 `json:"points"`
	Channel string  `json:"channel"`
	Detail  string  `json:"detail"`
}

// leverageRows validates a request into the rows the store keeps.
func leverageRows(in leverageRequest) ([]store.LeverageRow, error) {
	switch {
	case in.Source == "" || len(in.Source) > 200:
		return nil, fmt.Errorf("source must be 1-200 characters")
	case len(in.Rows) == 0 || len(in.Rows) > maxLeverageRows:
		return nil, fmt.Errorf("rows must number 1-%d", maxLeverageRows)
	}
	rows := make([]store.LeverageRow, 0, len(in.Rows))
	ranks := make(map[int]bool, len(in.Rows))
	for i, row := range in.Rows {
		sha, err := hex.DecodeString(row.SHA256)
		switch {
		case err != nil || len(sha) != 32:
			return nil, fmt.Errorf("row %d: sha256 must be 64 hex digits", i)
		case row.Rank < 1 || row.Rank > maxLeverageRows || ranks[row.Rank]:
			return nil, fmt.Errorf("row %d: rank must be a distinct integer 1-%d", i, maxLeverageRows)
		case row.Channel != "fp" && row.Channel != "cut":
			return nil, fmt.Errorf("row %d: channel must be fp or cut", i)
		case math.IsNaN(row.Points) || math.IsInf(row.Points, 0):
			return nil, fmt.Errorf("row %d: points must be finite", i)
		case len(row.Detail) > 1000:
			return nil, fmt.Errorf("row %d: detail must be at most 1000 characters", i)
		}
		ranks[row.Rank] = true
		rows = append(rows, store.LeverageRow{SHA256: sha, Rank: row.Rank, Points: row.Points,
			Channel: row.Channel, Detail: row.Detail})
	}
	return rows, nil
}

// handleLeverage replaces the leverage ranking: the order the leverage queue
// hands out good files in.
//
//	POST /v1/intake/leverage  leverageRequest → {"rows", "matched"}
//
// Posting again is harmless, so a producer can retry until it hears back. The
// legacy schema has no leverage queue.
func (s *apiServer) handleLeverage(w http.ResponseWriter, r *http.Request) {
	if s.results == nil {
		if s.db == nil {
			writeRetryable(w, retryAfterStarting, "starting", "Starting.")
			return
		}
		v1Error(w, http.StatusNotImplemented, "unsupported", "The legacy schema has no leverage queue.")
		return
	}
	var in leverageRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLeverageBody))
	if err := dec.Decode(&in); err != nil {
		v1Error(w, http.StatusBadRequest, "invalid_json", "Invalid json.")
		return
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		v1Error(w, http.StatusBadRequest, "trailing_data", "One ranking per request.")
		return
	}
	rows, err := leverageRows(in)
	if err != nil {
		v1Error(w, http.StatusBadRequest, "invalid_ranking", err.Error())
		return
	}
	// Detached: a producer that hangs up must not abort a ranking half-written.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), apiQueryTimeout)
	defer cancel()
	matched, err := s.results.SetLeverage(ctx, in.Source, rows)
	if err != nil {
		slog.ErrorContext(ctx, "leverage: store failed", "source", in.Source, "error", err, "remote", r.RemoteAddr)
		v1Error(w, http.StatusInternalServerError, "server_error", "Server error.")
		return
	}
	slog.InfoContext(ctx, "leverage ranking replaced", "source", in.Source,
		"rows", len(rows), "matched", matched, "remote", r.RemoteAddr)
	writeTriageJSON(w, struct {
		Rows    int `json:"rows"`
		Matched int `json:"matched"` // rows naming a file hopper holds
	}{len(rows), matched})
}
