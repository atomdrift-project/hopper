package hopper

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

// GauntletRun is one immutable batch of benchmark observations. An empty
// ObservedAt means the original scan time could not be recovered from history.
// Source identifies the original document, not the machine importing it.
//
// The field order is the JSON key order, which a stored run's digest hashes
// (PrepareGauntletRun): reordering it would make every stored run conflict
// with its own replay.
//
//nolint:govet // fieldalignment: the order is part of the stored digest
type GauntletRun struct {
	ID          string                   `json:"id"`
	Producer    string                   `json:"producer"`
	ObservedAt  string                   `json:"observed_at"`
	Source      string                   `json:"source"`
	Complete    bool                     `json:"complete"`
	Versions    map[string]string        `json:"versions,omitempty"`
	Rules       map[string]GauntletRules `json:"rules,omitempty"`
	Samples     []GauntletSample         `json:"samples,omitempty"`
	Annotations []json.RawMessage        `json:"annotations,omitempty"`
	Withdrawn   []string                 `json:"withdrawn,omitempty"`
}

// GauntletRules identifies the installed bundles; absent revisions stay unknown.
type GauntletRules struct {
	Channel string `json:"channel,omitempty"`
	Version string `json:"version,omitempty"`
	Traits  string `json:"traits,omitempty"`
	Models  string `json:"models,omitempty"`
}

// GauntletSample preserves a run member independently of the live sample
// catalog. Its field order is part of the run's digest, as GauntletRun's is.
//
//nolint:govet // fieldalignment: the order is part of the stored digest
type GauntletSample struct {
	SHA256   string           `json:"sha256"`
	Label    string           `json:"label"`
	Eligible bool             `json:"eligible"`
	Metadata json.RawMessage  `json:"metadata"`
	Results  []GauntletResult `json:"results,omitempty"`
}

// GauntletResult preserves one scanner outcome and its original verdict fields.
type GauntletResult struct {
	Scanner string          `json:"scanner"`
	Status  string          `json:"status"`
	Payload json.RawMessage `json:"payload"`
}

// GauntletEvidence travels with a selected sample. Completion covers this exact
// key, even if a newer observation arrives while Cyclotron is working.
type GauntletEvidence struct {
	Key        string          `json:"key"`
	RunID      string          `json:"run_id"`
	ObservedAt string          `json:"observed_at"`
	Expected   string          `json:"expected"`
	Status     string          `json:"status"`
	Rules      GauntletRules   `json:"rules"`
	Result     json.RawMessage `json:"result"`
}

// GauntletTime makes lexical timestamp ordering agree with chronological order.
func GauntletTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000000Z") }

func gauntletHashBytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func gauntletHashStrings(parts []string) string {
	// Run ids are this hash of this encoding, so it cannot change. A []string
	// always encodes.
	b, _ := json.Marshal(parts) //nolint:errcheck,errchkjson // a []string always encodes
	return gauntletHashBytes(b)
}

// GauntletRunID is independent of transport retries and git commit times.
// For an undated fragment, source supplies its identity instead of a guessed date.
func GauntletRunID(producer, at, source string) string {
	if at != "" {
		source = ""
	}
	return gauntletHashStrings([]string{producer, at, source})
}

func gauntletEvidenceKey(run GauntletRun, s GauntletSample, r GauntletResult) string {
	rules := run.Rules[r.Scanner]
	version := rules.Version
	if version == "" {
		version = run.Versions[r.Scanner]
	}
	fallback := ""
	if version == "" || rules.Traits == "" || rules.Models == "" {
		fallback = run.ID
	}
	return gauntletHashStrings([]string{
		s.SHA256, r.Scanner, s.Label, r.Status,
		version, rules.Channel, rules.Traits, rules.Models, fallback,
	})
}

func validGauntletSHA(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && strings.ToLower(s) == s
}

// NormalizeGauntletRun validates and canonicalizes a copy, leaving the caller's
// slices untouched. Explicit enum validation keeps unknown outcomes out of triage.
func NormalizeGauntletRun(in GauntletRun) (GauntletRun, error) {
	r := in
	if r.Producer == "" || len(r.Producer) > 200 || r.Source == "" || len(r.Source) > 2000 {
		return r, errors.New("producer and source are required and must be bounded")
	}
	if r.ObservedAt != "" {
		at, err := time.Parse(time.RFC3339Nano, r.ObservedAt)
		if err != nil {
			return r, fmt.Errorf("observed_at: %w", err)
		}
		r.ObservedAt = GauntletTime(at)
	}
	want := GauntletRunID(r.Producer, r.ObservedAt, r.Source)
	if r.ID != "" && r.ID != want {
		return r, errors.New("run id does not match its identity")
	}
	r.ID = want
	r.Samples = slices.Clone(r.Samples)
	slices.SortFunc(r.Samples, func(a, b GauntletSample) int { return strings.Compare(a.SHA256, b.SHA256) })
	for i := range r.Samples {
		s := &r.Samples[i]
		if !validGauntletSHA(s.SHA256) || (i > 0 && r.Samples[i-1].SHA256 == s.SHA256) {
			return r, errors.New("invalid or duplicate sample sha256")
		}
		if s.Label == "withdrawn" {
			r.Withdrawn = append(slices.Clone(r.Withdrawn), s.SHA256)
		}
		switch s.Label {
		case "good", "bad", "withdrawn":
		default:
			return r, fmt.Errorf("invalid cohort label %q", s.Label)
		}
		if err := normalizeGauntletSample(s); err != nil {
			return r, err
		}
	}
	r.Annotations = slices.Clone(r.Annotations)
	for i, b := range r.Annotations {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(b, &object); err != nil || object == nil {
			return r, errors.New("annotation must be an object")
		}
		c, err := json.Marshal(object)
		if err != nil {
			return r, fmt.Errorf("annotation: %w", err)
		}
		r.Annotations[i] = c
	}

	r.Withdrawn = slices.Clone(r.Withdrawn)
	slices.Sort(r.Withdrawn)
	r.Withdrawn = slices.Compact(r.Withdrawn)
	for _, sha := range r.Withdrawn {
		if !validGauntletSHA(sha) {
			return r, errors.New("invalid withdrawal sha256")
		}
	}
	return r, nil
}

// normalizeGauntletSample canonicalizes one sample of a run in place: its
// metadata re-encoded, its results sorted by scanner and checked.
func normalizeGauntletSample(s *GauntletSample) error {
	if len(s.Metadata) == 0 {
		s.Metadata = json.RawMessage(`{}`)
	}
	var meta map[string]json.RawMessage
	if err := json.Unmarshal(s.Metadata, &meta); err != nil || meta == nil {
		return errors.New("sample metadata must be an object")
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("sample metadata: %w", err)
	}
	s.Metadata = b
	s.Results = slices.Clone(s.Results)
	slices.SortFunc(s.Results, func(a, b GauntletResult) int { return strings.Compare(a.Scanner, b.Scanner) })
	for j := range s.Results {
		v := &s.Results[j]
		if v.Scanner == "" || len(v.Scanner) > 100 || (j > 0 && s.Results[j-1].Scanner == v.Scanner) {
			return errors.New("invalid or duplicate scanner")
		}
		switch v.Status {
		case "benign", "detected", "skipped", "error", "nodata":
		default:
			return fmt.Errorf("invalid status %q", v.Status)
		}
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(v.Payload, &payload); err != nil || payload == nil {
			return errors.New("verdict payload must be an object")
		}
		for key, want := range map[string]string{"scanner": v.Scanner, "status": v.Status} {
			var got string
			if json.Unmarshal(payload[key], &got) != nil || got != want {
				return fmt.Errorf("verdict payload %s disagrees with result", key)
			}
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("verdict payload: %w", err)
		}
		v.Payload = b
	}
	return nil
}

// PrepareGauntletRun normalizes a run and lays it out as the rows it is kept
// in: the digest an identical replay must match, and each result's evidence
// key. Both backends write from it, so they agree on every key a review
// answers.
func PrepareGauntletRun(in GauntletRun) (store.GauntletRun, error) {
	r, err := NormalizeGauntletRun(in)
	if err != nil {
		return store.GauntletRun{}, err
	}
	payload, err := json.Marshal(r)
	if err != nil {
		return store.GauntletRun{}, err
	}
	meta := r
	meta.Samples = nil
	metadata, err := json.Marshal(meta)
	if err != nil {
		return store.GauntletRun{}, err
	}
	out := store.GauntletRun{
		ID: r.ID, Producer: r.Producer, ObservedAt: r.ObservedAt, Source: r.Source,
		Digest: gauntletHashBytes(payload), Metadata: string(metadata),
		Samples: make([]store.GauntletSample, len(r.Samples)), Withdrawn: r.Withdrawn,
	}
	for i, s := range r.Samples {
		results := make([]store.GauntletResult, len(s.Results))
		for j, v := range s.Results {
			results[j] = store.GauntletResult{
				Scanner: v.Scanner, Status: v.Status, EvidenceKey: gauntletEvidenceKey(r, s, v), Payload: string(v.Payload),
			}
		}
		out.Samples[i] = store.GauntletSample{
			SHA256: s.SHA256, Label: s.Label, Eligible: s.Eligible, Metadata: string(s.Metadata), Results: results,
		}
	}
	return out, nil
}

// IsGauntletQueue reports whether name is one of the gauntlet queues, which
// carry their observation with each sample and drain through the
// evidence-keyed "gauntlet" report.
func IsGauntletQueue(name string) bool {
	return name == "gauntlet" || name == "gauntlet-72h"
}
