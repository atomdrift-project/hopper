package scanresult

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// The lines Encode writes. They are the ones Decode reads, less the spellings
// it accepts only for older senders.
type (
	stampOut struct {
		At        time.Time `json:"at"`
		Cutoff    *uint16   `json:"cutoff,omitempty"`
		Engine    string    `json:"engine"`
		Ruleset   string    `json:"ruleset"`
		RulesetAt string    `json:"ruleset_at,omitempty"`
		Feed      string    `json:"feed,omitempty"`
		Level     int       `json:"level,omitempty"`
	}
	headerOut struct {
		Scan  stampOut `json:"scan"`
		V     int      `json:"v"`
		Files int      `json:"files"`
	}
	contentsOut struct {
		Children []int    `json:"children"`
		Paths    []string `json:"paths"`
	}
	fileOut struct {
		Contents       *contentsOut               `json:"contents,omitempty"`
		Refs           *[]Ref                     `json:"refs,omitempty"`
		Scanners       map[string]json.RawMessage `json:"scanners,omitempty"`
		SHA256         string                     `json:"sha256"`
		Type           string                     `json:"type"`
		Report         string                     `json:"report,omitempty"`
		Verdict        json.RawMessage            `json:"verdict,omitempty"`
		ML             json.RawMessage            `json:"ml,omitempty"`
		Floor          json.RawMessage            `json:"floor,omitempty"`
		LLM            json.RawMessage            `json:"llm,omitempty"`
		DriftTraits    json.RawMessage            `json:"drift_traits,omitempty"`
		DriftHeuristic json.RawMessage            `json:"drift_heuristic,omitempty"`
		DriftLLM       json.RawMessage            `json:"drift_llm,omitempty"`
		DriftML        json.RawMessage            `json:"drift_ml,omitempty"`
		Ident          json.RawMessage            `json:"ident,omitempty"`
		Size           int64                      `json:"size"`
	}
)

// Encode writes files as the body Decode reads, under the first one's stamp.
// It names no worker. Files that fail [Check] are refused.
func Encode(files []File) ([]byte, error) {
	if err := Check(files); err != nil {
		return nil, err
	}
	s := files[0].Scan
	if s.At.IsZero() || s.Ruleset == "" {
		return nil, errors.New("scanresult: encode: a stamp needs a time and a ruleset")
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b) // ends each value with a newline
	enc.SetEscapeHTML(false)
	err := enc.Encode(headerOut{V: Version, Files: len(files), Scan: stampOut{
		At: s.At.UTC(), Cutoff: s.PolicyCutoff(), Engine: s.Engine, Ruleset: s.Ruleset,
		RulesetAt: s.RulesetAt, Feed: s.Feed, Level: s.Level,
	}})
	if err != nil {
		return nil, fmt.Errorf("scanresult: encode header: %w", err)
	}
	for i := range files {
		f := &files[i]
		line := fileOut{
			SHA256: hex.EncodeToString(f.SHA256), Size: f.Size, Type: f.Type,
			Report: hex.EncodeToString(f.Report), Verdict: f.Verdict, Scanners: f.Scanners,
			ML: f.Jurors["ml"], Floor: f.Jurors["floor"], LLM: f.Jurors["llm"],
			DriftTraits: f.Jurors["drift_traits"], DriftHeuristic: f.Jurors["drift_heuristic"],
			DriftLLM: f.Jurors["drift_llm"], DriftML: f.Jurors["drift_ml"],
		}
		// Decode reads an absent block on a judged file as null.
		if string(f.Ident) != "null" {
			line.Ident = f.Ident
		}
		if f.Children != nil {
			line.Contents = &contentsOut{Children: f.Children, Paths: f.Paths}
			if f.Paths == nil {
				line.Contents.Paths = []string{}
			}
		}
		if f.Refs != nil {
			line.Refs = &f.Refs
		}
		if err := enc.Encode(line); err != nil {
			return nil, fmt.Errorf("scanresult: encode file %d: %w", i, err)
		}
	}
	for i := range files {
		if files[i].Report != nil {
			b.Write(files[i].ReportLine)
			b.WriteByte('\n')
		}
	}
	return b.Bytes(), nil
}
