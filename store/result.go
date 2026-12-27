package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/atomdrift-project/hopper/scanresult"
)

const (
	// resultMembers bounds the member rows one rebuilt result lists.
	resultMembers = 1024
	// resultReports bounds the bytes of reports in one: a member whose report
	// would pass it is listed without one, as scan does with a body too large.
	resultReports = 32 << 20
)

// atomscanExtras are what Write adds to atomscan's object in summary. They are
// the scan's stamp, or copied from the report, not part of the verdict.
var atomscanExtras = []string{"cutoff", "eng", "level", "mol", "shape"}

// Result rebuilds the result body of the newest scan of exact bytes that
// reached a verdict, the scanned artifact first, ready for scanresult.Encode.
// It is what the store holds now, not a copy of one upload: a member's opinion
// may come from another archive's scan, and a member's juror that found
// nothing was never stored. ErrNotFound means there is no verdict with a
// report to rebuild one from.
func (st *Store) Result(ctx context.Context, digest []byte) ([]scanresult.File, error) {
	s, err := st.Sample(ctx, digest)
	if err != nil {
		return nil, err
	}
	verdict, judged := s.Opinions["atomscan"]
	if !judged || verdict.Outcome != "ok" {
		return nil, ErrNotFound
	}
	stamp, err := st.stampOf(ctx, s, &verdict)
	if err != nil {
		return nil, err
	}

	root := scanresult.File{SHA256: s.SHA256, Type: s.Type, Size: s.Size, Ident: s.Ident, Scan: stamp}
	if err := setOpinions(&root, s.Opinions, scanresult.Jurors); err != nil {
		return nil, fmt.Errorf("store: result %x: %w", digest, err)
	}
	for _, name := range scanresult.Scanners {
		o, ok := s.Opinions[name]
		if !ok {
			continue
		}
		obj, err := scannerObject(&o)
		if err != nil {
			return nil, fmt.Errorf("store: result %x: %s: %w", digest, name, err)
		}
		if root.Scanners == nil {
			root.Scanners = map[string]json.RawMessage{}
		}
		root.Scanners[name] = obj
	}
	if root.Refs, err = st.refsOf(ctx, s.ID); err != nil {
		return nil, err
	}

	members, _, err := st.Members(ctx, s.ID, resultMembers)
	if err != nil {
		return nil, err
	}
	files, ids := []scanresult.File{root}, []int64{s.ID}
	index := map[int64]int{s.ID: 0}
	type edge struct {
		path      string
		parent, m int64
	}
	seen := map[edge]bool{} // an archive held twice lists its members twice
	for i := range members {
		m := &members[i]
		e := edge{m.Path, m.Parent, m.ID}
		parent, known := index[m.Parent]
		if !known || seen[e] || m.ID == m.Parent || len(files[parent].Children) == scanresult.MaxMembers {
			continue
		}
		seen[e] = true
		at, listed := index[m.ID]
		if !listed {
			f := scanresult.File{SHA256: m.SHA256, Type: m.Type, Size: m.Size, Scan: stamp}
			// A member's line can speak only for these two.
			if err := setOpinions(&f, m.Opinions, []string{"floor", "ml"}); err != nil {
				return nil, fmt.Errorf("store: result %x: member %x: %w", digest, m.SHA256, err)
			}
			at = len(files)
			index[m.ID], files, ids = at, append(files, f), append(ids, m.ID)
		}
		files[parent].Children = append(files[parent].Children, at)
		files[parent].Paths = append(files[parent].Paths, m.Path)
	}

	reports, err := st.Reports(ctx, ids)
	if err != nil {
		return nil, err
	}
	if len(reports[s.ID]) == 0 {
		return nil, ErrNotFound
	}
	room := resultReports
	for i, id := range ids {
		report := reports[id]
		if len(report) == 0 || files[i].Verdict == nil || (i > 0 && len(report) > room) {
			continue
		}
		room -= len(report)
		sum := sha256.Sum256(report)
		files[i].ReportLine, files[i].Report = report, sum[:]
	}
	return files, nil
}

// stampOf is the stamp of the scan that last confirmed verdict.
func (st *Store) stampOf(ctx context.Context, s *Sample, verdict *Opinion) (scanresult.Stamp, error) {
	stamp := scanresult.Stamp{At: verdict.FormedAt, Ruleset: verdict.Ruleset}
	var extras struct {
		Cutoff *uint16 `json:"cutoff"`
		Engine string  `json:"eng"`
		Level  int     `json:"level"`
	}
	if len(verdict.Summary) > 0 {
		if err := json.Unmarshal(verdict.Summary, &extras); err != nil {
			return stamp, fmt.Errorf("store: stamp of sample %d: %w", s.ID, err)
		}
	}
	stamp.Cutoff, stamp.Engine, stamp.Level = extras.Cutoff, extras.Engine, extras.Level
	if s.Scan != nil && s.Scan.Ruleset != "" {
		stamp.At, stamp.Ruleset = s.Scan.At, s.Scan.Ruleset
		if s.Scan.Engine != "" {
			stamp.Engine = s.Scan.Engine
		}
	}
	var committed *time.Time
	err := st.pool.QueryRow(ctx, `SELECT committed_at, coalesce(feed, '') FROM rulesets WHERE ruleset = $1`,
		stamp.Ruleset).Scan(&committed, &stamp.Feed)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return stamp, fmt.Errorf("store: ruleset of sample %d: %w", s.ID, err)
	}
	if committed != nil {
		stamp.RulesetAt = committed.UTC().Format(time.RFC3339)
	}
	return stamp, nil
}

// refsOf returns what the sample points at; empty, not nil, when nothing.
func (st *Store) refsOf(ctx context.Context, id int64) ([]scanresult.Ref, error) {
	rows, err := st.pool.Query(ctx, `SELECT r.kind::text, n.name, r.version, r.requested, r.fetched
		FROM refs r JOIN names n ON n.id = r.name_id
		WHERE r.sample_id = $1 ORDER BY n.name, r.version, r.kind`, id)
	if err != nil {
		return nil, fmt.Errorf("store: refs: %w", err)
	}
	refs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (scanresult.Ref, error) {
		var r scanresult.Ref
		var fetched []byte
		err := row.Scan(&r.Kind, &r.Name, &r.Version, &r.Requested, &fetched)
		r.SHA256 = hex.EncodeToString(fetched)
		return r, err
	})
	if err != nil {
		return nil, fmt.Errorf("store: refs: %w", err)
	}
	if refs == nil {
		refs = []scanresult.Ref{}
	}
	return refs, nil
}

// setOpinions puts atomscan's verdict on f and, when that scan succeeded, the named
// jurors. A file atomscan never judged is only named.
func setOpinions(f *scanresult.File, opinions map[string]Opinion, jurors []string) error {
	verdict, ok := opinions["atomscan"]
	if !ok {
		return nil
	}
	var err error
	if f.Verdict, err = opinionObject(&verdict, atomscanExtras...); err != nil {
		return fmt.Errorf("atomscan: %w", err)
	}
	if verdict.Outcome != "ok" {
		return nil
	}
	for _, name := range jurors {
		o, ok := opinions[name]
		if !ok {
			continue
		}
		var obj json.RawMessage
		var err error
		if isDriftJuror(name) {
			// The scan in the header may be newer than the comparison.
			obj, err = scannerObject(&o)
		} else {
			obj, err = opinionObject(&o)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if f.Jurors == nil {
			f.Jurors = map[string]json.RawMessage{}
		}
		f.Jurors[name] = obj
	}
	return nil
}

// opinionObject is o as its scanner sent it: summary, less the keys in without,
// with the fields the store keeps as columns put back.
func opinionObject(o *Opinion, without ...string) (json.RawMessage, error) {
	obj, err := summaryOf(o)
	if err != nil {
		return nil, err
	}
	for key := range obj {
		if slices.Contains(without, key) {
			delete(obj, key)
		}
	}
	return json.Marshal(obj)
}

// scannerObject is opinionObject for a scanner that is not atomdrift's, whose
// object also carries its own engine and rules (scanresult.SplitScanner).
func scannerObject(o *Opinion) (json.RawMessage, error) {
	obj, err := summaryOf(o)
	if err != nil {
		return nil, err
	}
	if engine, ok := obj["eng"]; ok {
		obj["engine"] = engine
		delete(obj, "eng")
	}
	obj["ruleset"] = o.Ruleset
	return json.Marshal(obj)
}

func summaryOf(o *Opinion) (map[string]any, error) {
	obj := map[string]any{}
	if len(o.Summary) > 0 {
		raw := map[string]json.RawMessage{} // values stay as they were written
		if err := json.Unmarshal(o.Summary, &raw); err != nil {
			return nil, err
		}
		for k, v := range raw {
			obj[k] = v
		}
	}
	obj["outcome"] = o.Outcome
	if o.Class != "" {
		obj["class"] = o.Class
	}
	if o.FiresAt != nil {
		obj["fires_at"] = *o.FiresAt
	}
	return obj, nil
}
