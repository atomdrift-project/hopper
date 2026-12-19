package store

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// File is a [Sample] with everything a page about it, or a lookup of it,
// reads that does not depend on what it contains or points at.
type File struct {
	*Sample

	// Record is the file as a lookup serves it (BySHA256).
	Record *Record
	// Filed is the newest report of the type asked for that triage filed
	// about the file; nil when there is none.
	Filed *FiledReport
	// Report is atomscan's stored report, as it was uploaded; nil when there
	// is none.
	Report []byte
	// Sightings are the ledger's rows about the file's digest, then those
	// about its release's name, as Sightings returns them.
	Sightings []Sighting
	// Holds is set when the file holds others (Members), and Refers when it
	// points at any: a file that does neither has nothing to Raise it.
	Holds  bool
	Refers bool
}

// File returns what the store holds about exact bytes, with the newest report
// of type filed (LatestReport), in one statement.
func (st *Store) File(ctx context.Context, sha256 []byte, filed string) (*File, error) {
	var (
		committed                *time.Time
		feed                     string
		packed, ledger, reported []byte
		holds, refers            bool
	)
	s, err := st.sample(ctx, `, rs.committed_at, coalesce(rs.feed, ''),
			(SELECT a.detail FROM verdicts a WHERE a.sample_id = s.id AND a.scanner_id = $2),
			(SELECT json_agg(x) FROM (`+sightingColumns+` FROM sightings g
				WHERE g.subject = ANY (ARRAY[encode(s.sha256, 'hex'), n.name])
				ORDER BY g.subject IS DISTINCT FROM encode(s.sha256, 'hex'), g.source, g.affected LIMIT $3) x),
			(SELECT json_build_object('ID', r.id, 'Type', r.report_type, 'Content', r.content, 'Provider', r.provider,
				'DurationMS', r.duration_ms, 'CreatedAt', r.created_at)
			 FROM reports r WHERE r.sample_id = s.id AND r.report_type = $4 ORDER BY r.created_at DESC LIMIT 1),
			EXISTS (SELECT 1 FROM contents k WHERE k.parent_id = s.id AND cardinality(k.child_ids) > 0),
			EXISTS (SELECT 1 FROM refs f WHERE f.sample_id = s.id)`,
		`LEFT JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = $2
		`+rulesetJoin,
		[]any{sha256, atomscan, ledgerRows, filed}, &committed, &feed, &packed, &ledger, &reported, &holds, &refers)
	if err != nil {
		return nil, err
	}
	f := &File{Sample: s, Holds: holds, Refers: refers}
	if f.Record, err = s.record(committed, feed); err != nil {
		return nil, err
	}
	if len(packed) > 0 {
		if f.Report, err = st.dec.DecodeAll(packed, nil); err != nil {
			return nil, fmt.Errorf("store: report of sample %d: %w", s.ID, err)
		}
	}
	if f.Sightings, err = jsonRows[Sighting](ledger); err != nil {
		return nil, fmt.Errorf("store: sightings of sample %d: %w", s.ID, err)
	}
	for i := range f.Sightings {
		f.Sightings[i].clean()
	}
	if len(reported) > 0 {
		if err := json.Unmarshal(reported, &f.Filed); err != nil {
			return nil, fmt.Errorf("store: report about sample %d: %w", s.ID, err)
		}
		f.Filed.CreatedAt = f.Filed.CreatedAt.UTC()
	}
	return f, nil
}

// record is s as BySHA256 returns it. committed and feed are its ruleset's.
func (s *Sample) record(committed *time.Time, feed string) (*Record, error) {
	r := &Record{
		ID: s.ID, SHA256: s.SHA256, Name: s.Name, Version: s.Version, Feed: feed, Label: s.Label, LabelSource: s.LabelSource,
		IngestedAt: s.CreatedAt, Identity: s.Identity,
	}
	if s.DescribedBy == DescribedByRuling {
		r.Description = s.Description
	}
	atom, judged := s.Opinions[scannerNames[atomscan]]
	r.Class, r.FiresAt = atom.Class, atom.FiresAt
	var scanned *time.Time
	var engine string
	if s.Scan != nil {
		r.Ruleset, engine = s.Scan.Ruleset, s.Scan.Engine
	}
	r.Ruleset = cmp.Or(r.Ruleset, atom.Ruleset)
	if judged {
		scanned = &atom.FormedAt
		if s.Scan != nil {
			scanned = &s.Scan.At
		}
	}
	if err := r.analyzed(scanned, committed, engine, atom.Summary); err != nil {
		return nil, err
	}
	return r, nil
}
