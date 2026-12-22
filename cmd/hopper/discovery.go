package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

var discoveryPolicy = sync.OnceValue(func() hopper.DiscoveryPolicy {
	raw, ok := os.LookupEnv("HOPPER_DISCOVERY_SOURCES")
	if !ok {
		return hopper.DefaultDiscoveryPolicy()
	}
	if raw == "" {
		return nil
	}
	var p hopper.DiscoveryPolicy
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		slog.Error("invalid discovery source configuration", "error", err)
		return nil
	}
	for _, v := range p {
		if v.Revision == "" || len(v.Scopes) == 0 || v.ClockSkewSeconds < 0 || v.ClockSkewSeconds > 600 ||
			(v.CompleteSnapshot && (v.FreshForSeconds <= 0 || v.FreshForSeconds > 604800)) {
			slog.Error("invalid discovery source policy")
			return nil
		}
	}
	return p
})

func (s *apiServer) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	var req hopper.DiscoveryHashes
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil || len(req.SHA256) > store.MaxFeedLimit {
		v1Error(w, http.StatusBadRequest, "invalid_discovery_request", "Invalid discovery request.")
		return
	}
	p := discoveryPolicy()
	ctx, cancel := context.WithTimeout(r.Context(), v1LookupTimeout)
	defer cancel()
	out, err := p.Assess(ctx, s.results, req.SHA256)
	if err != nil {
		slog.WarnContext(r.Context(), "discovery read failed", "error", err)
		v1Error(w, http.StatusServiceUnavailable, "discovery_unavailable", "Discovery unavailable.")
		return
	}
	writeDiscoveryJSON(w, out)
}

func writeDiscoveryJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Warn("discovery response write failed", "error", err)
	}
}

type discoverySnapshotRequest struct {
	hopper.DiscoveryPoll

	Sightings []hopper.Sighting `json:"sightings"`
	Backfill  bool              `json:"backfill"`
	Streamed  bool              `json:"streamed,omitempty"`
}

func (s *apiServer) handleDiscoveryPoll(w http.ResponseWriter, r *http.Request) {
	if s.results == nil {
		writeRetryable(w, retryAfterStarting, "starting", "Starting.")
		return
	}
	var req discoverySnapshotRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSightingBody))
	err := dec.Decode(&req)
	if err != nil || dec.Decode(new(json.RawMessage)) != io.EOF || len(req.Sightings) > 5000 {
		v1Error(w, http.StatusBadRequest, "invalid_discovery_poll", "Invalid discovery poll.")
		return
	}
	p := discoveryPolicy()[req.Source]
	operator := p.Operator
	if operator == "" {
		operator = req.Source
	}
	now := time.Now().UTC()
	fresh := p.FreshForSeconds
	if fresh <= 0 {
		v1Error(w, http.StatusBadRequest, "discovery_source_unapproved", "Discovery poll is outside the approved source policy.")
		return
	}
	if p.Revision != req.Revision || req.StartedAt.Before(now.Add(-time.Duration(fresh)*time.Second)) ||
		req.StartedAt.After(now.Add(time.Duration(p.ClockSkewSeconds)*time.Second)) {
		v1Error(w, http.StatusBadRequest, "discovery_source_unapproved", "Discovery poll is outside the approved source policy.")
		return
	}
	validateSightings := func() bool {
		for i := range req.Sightings {
			g := &req.Sightings[i]
			t := g.Discovery
			scope := "sha256"
			if strings.HasPrefix(g.Subject, "pkg:") {
				scope, _, _ = strings.Cut(g.Subject, "/")
			}
			if t == nil || g.Source != req.Source || g.Operator != operator || t.Revision != p.Revision ||
				(scope != "sha256" && !slices.Contains(p.Scopes, scope)) || t.ObservedAt.Before(req.StartedAt) ||
				!validDiscoveryTiming(t, p, now) {
				v1Error(w, http.StatusBadRequest, "invalid_discovery_sighting", "Invalid discovery sighting.")
				return false
			}
		}
		return true
	}
	var changed int
	switch r.PathValue("step") {
	case "begin":
		err = s.results.BeginDiscoveryPoll(r.Context(), req.Source, req.Revision, req.StartedAt)
	case "batch":
		if !validateSightings() {
			return
		}
		changed, err = hopper.DiscoveryBatch(r.Context(), s.results, req.DiscoveryPoll, p.CompleteSnapshot, req.Sightings, req.Backfill)
	case "complete":
		if req.Streamed {
			err = s.results.CompleteDiscoveryPoll(r.Context(), req.Source, req.Revision, req.StartedAt)
			break
		}
		if !p.CompleteSnapshot {
			v1Error(w, http.StatusBadRequest, "discovery_source_unapproved", "Discovery poll is outside the approved source policy.")
			return
		}
		if req.Sightings == nil {
			v1Error(w, http.StatusBadRequest, "missing_discovery_sightings", "Expected a sightings array.")
			return
		}
		if !validateSightings() {
			return
		}
		changed, err = hopper.DiscoverySnapshot(r.Context(), s.results, req.DiscoveryPoll, req.Sightings, req.Backfill)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		slog.WarnContext(r.Context(), "discovery snapshot failed", "source", req.Source, "error", err)
		v1Error(w, http.StatusConflict, "discovery_poll_failed", "Discovery poll could not be certified.")
		return
	}
	writeDiscoveryJSON(w, sightingsResponse{Changed: changed})
}

func validDiscoveryTiming(t *store.SightingTiming, p hopper.DiscoverySource, now time.Time) bool {
	return t != nil && p.Revision != "" && p.Revision == t.Revision &&
		t.ObservedAt.After(time.Unix(0, 0)) && !t.ObservedAt.After(now.Add(time.Duration(p.ClockSkewSeconds)*time.Second)) &&
		t.LastAbsentAt.IsZero() && t.ChangedAt.IsZero() && !t.Conflict
}

func (s *apiServer) handlePublicationReport(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	report, err := discoveryPolicy().PublicationReport(ctx, s.results, r.URL.Query().Get("source"))
	if err != nil {
		slog.WarnContext(ctx, "publication report failed", "error", err)
		v1Error(w, http.StatusServiceUnavailable, "publication_report_unavailable", "Publication report unavailable.")
		return
	}
	writeDiscoveryJSON(w, report)
}
