// Package store reads and writes hopper's verdict schema: samples, one
// verdict per scanner, archive contents and references, the scan queue and
// the triage queues. See PLAN.md for the design and schema.sql for the
// tables.
//
// A sample is identified by its sha256 (32 bytes) or, for a package release,
// by a name (a PURL without its version) and a version. What a scanner
// concluded lives in verdicts; atomscan's row is the one lookups serve.
package store

import (
	"cmp"
	"context"
	_ "embed" // for Schema
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/atomdrift-project/hopper/pkgparse"
	"github.com/atomdrift-project/hopper/scanresult"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/klauspost/compress/zstd"
)

// Schema is the DDL that creates the verdict schema in an empty database.
//
//go:embed schema.sql
var Schema string

// ErrNotFound reports that no sample matches the key.
var ErrNotFound = errors.New("store: not found")

// atomscan is the scanner whose verdict a lookup serves; see the scanners table.
const atomscan = 1

// jurors maps a juror's name in a result to its row in the scanners table,
// and outside does the same for the scanners that are not atomdrift's. Both
// name every scanner package scanresult lets a result carry.
var (
	jurors  = map[string]int16{"floor": 2, "ml": 3, "llm": 4, "drift_heuristic": 5, "drift_llm": 8, "drift_ml": 10}
	outside = map[string]int16{"clamav": 6, "malcontent": 7, "guarddog": 9}
)

func isDriftJuror(name string) bool {
	return name == "drift_heuristic" || name == "drift_llm" || name == "drift_ml"
}

// NameOf spells a package name as every table that holds one does: canonical,
// without a version, and without qualifiers other than repository_url. It is
// the sightings ledger's spelling of a package subject (normalizeSubject in
// hopper.go), so names, refs and sightings join by equality. A URL is kept as
// it is.
func NameOf(s string) string {
	if !strings.HasPrefix(s, "pkg:") {
		return s
	}
	return pkgparse.VersionlessPURL(pkgparse.CanonicalizePURL(s))
}

// Finding is one of a file's strongest traits: crit 4 is suspicious, 5 hostile.
type Finding = scanresult.Finding

// Record is atomscan's current verdict on one file, as a lookup serves it.
type Record struct {
	// ScannedAt is the verdict’s last successful confirmation; zero if unknown.
	ScannedAt time.Time
	// IngestedAt is when hopper first received the bytes (samples.created_at):
	// how long the corpus has known them, whatever has happened to them since.
	IngestedAt time.Time
	// FiresAt is the tightest false-positive budget at which the file grades
	// hostile: lower is worse, -1 never fires, nil means no level was measured.
	FiresAt       *int
	DefaultFPR    *uint16
	AssignedClass string // explicit non-model or unmeasured opinion
	// Name is the release's PURL without a version, empty for a loose file.
	Name    string
	Version string
	// Label is the sample's label and LabelSource who set it. Most labels are
	// a pool's, set as files arrive; [Reviewed] says which are a review's.
	Label       string
	LabelSource string
	// Class is benign, suspicious or hostile; empty when atomscan reached none.
	Class string
	// Ruleset is the analyzer judgment the verdict was produced under, and
	// Engine the scan build. A build can change without the judgment changing.
	Ruleset string
	// RulesetAt is when the ruleset's traits were committed, and Feed the
	// feed they came from; zero and empty when no upload said.
	RulesetAt time.Time
	Feed      string
	Engine    string
	Reason    string
	// Description and Identity are what the operator who ruled on the file
	// said it is, while the file keeps the label that ruling left
	// (store.Describe); Sentence joins them.
	Description string
	Identity    string
	Findings    []Finding
	SHA256      []byte
	ID          int64
	// Analyzed is false until a scan succeeds.
	Analyzed bool
}

// Reviewed reports whether a label set by source is a review's: a person's
// through the triage API ("triage", or "triage/" and a batch name), or an
// automated reviewer's that judges one file at a time before it labels:
// cyclotron ("cyclotron:" and its queue) and promoter, which holds a file
// back before calling it good. A pool's label (harvest, forager, poppy) is
// not one: pools label what they ingest, and would clear a compromised
// release of a popular package as readily as an honest one. A best guess is
// not a review. Only a reviewed label overrides what the scanners measured.
// reviewedGood is the same rule in SQL.
func Reviewed(source string) bool {
	if strings.HasSuffix(source, "/best_guess") {
		return false
	}
	return source == "triage" || strings.HasPrefix(source, "triage/") ||
		source == "promoter" || strings.HasPrefix(source, "cyclotron:")
}

// reviewedBy is Reviewed in SQL, for the label of a samples row aliased
// alias. It is never null.
func reviewedBy(alias string) string {
	src := "coalesce(" + alias + ".label_source, '')"
	return "(" + src + ` NOT LIKE '%/best\_guess'
	AND (` + src + ` IN ('triage', 'promoter') OR ` + src + ` LIKE 'triage/%' OR ` + src + ` LIKE 'cyclotron:%'))`
}

// reviewedGood is the SQL for a samples row aliased c labelled good by review
// (Reviewed). It is never null: bool_and skips nulls, so a null here would let
// an unreviewed file pass for a cleared one.
var reviewedGood = `(c.label = 'good' AND ` + reviewedBy("c") + `)`

// summary is the part of atomscan's verdict summary a lookup reads. It is at
// most 1 KB and stored inline, and recordColumns leave the report out, so
// serving a record never reads one.
type summary struct {
	Cutoff     *uint16 `json:"cutoff"`
	DefaultFPR *uint16 `json:"default_fpr"`
	By         string  `json:"by"`
	Engine     string  `json:"eng"`
	Reason     string  `json:"reason"`
	// Mol is the malecule formula atomscan's report states, and Shape its
	// shape (mol.Shape); both empty when it states none. Write copies them
	// out of the report, which no lookup or feed reads.
	Mol   string    `json:"mol"`
	Shape string    `json:"shape"`
	Top   []Finding `json:"top"`
}

// Store reads and writes the verdict schema through a connection pool.
type Store struct {
	pool *pgxpool.Pool
	enc  *zstd.Encoder // reports are compressed here, not by PostgreSQL
	dec  *zstd.Decoder
	// afterRead, when set, is called in each Write after it has read what is
	// stored and before it locks anything to write: a test's hook for
	// interleaving two writers. Nil outside tests.
	afterRead func()
	// changed is told of the files whose served answer a commit changed
	// (OnChange); nil tells no one.
	changed func(context.Context, []Change)
	// pending, when set, holds the archives whose contents await a cascade
	// (DeferCascades).
	pending chan int64
	// noted holds each ruleset this process has recorded (noteRuleset).
	noted sync.Map
	// facets holds the id of each facet a feed has asked for (facetsNamed).
	facets sync.Map
	// popularDeps is what the popular queue last resolved.
	popularDeps popularDependencyCache
}

// New returns a Store that uses pool. The caller owns the pool.
func New(pool *pgxpool.Pool) (*Store, error) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, fmt.Errorf("store: zstd encoder: %w", err)
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(scanresult.MaxLine))
	if err != nil {
		return nil, fmt.Errorf("store: zstd decoder: %w", err)
	}
	return &Store{pool: pool, enc: enc, dec: dec}, nil
}

// Report returns atomscan's stored report for exact bytes, as it was uploaded.
// SQL never looks inside a report; a reader that wants one asks here.
func (st *Store) Report(ctx context.Context, sha256 []byte) ([]byte, error) {
	var packed []byte
	err := st.pool.QueryRow(ctx, `SELECT v.detail FROM samples s
		JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = $2
		WHERE s.sha256 = $1 AND v.detail IS NOT NULL`, sha256, atomscan).Scan(&packed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: report: %w", err)
	}
	report, err := st.dec.DecodeAll(packed, nil)
	if err != nil {
		return nil, fmt.Errorf("store: report %x: %w", sha256, err)
	}
	return report, nil
}

// Successful analysis time for a standalone artifact or a member. The
// verdict timestamp also serves rows written before scans.confirmed_at existed.
const successfulAnalysisAt = `CASE WHEN v.outcome = 'ok' THEN coalesce(sc.confirmed_at, v.formed_at) END`

const recordColumns = `s.id, s.sha256, coalesce(n.name, ''), coalesce(s.version, ''),
	coalesce(v.class::text, ''), coalesce(sc.ruleset, v.ruleset, ''),
	` + successfulAnalysisAt + `,
	coalesce(sc.engine, ''), v.fires_at, v.summary, rs.committed_at, coalesce(rs.feed, ''),
	s.label::text, coalesce(s.label_source, ''), s.created_at, coalesce(d.description, ''), coalesce(d.identity, '')`

// rulesetJoin names when the record's ruleset was committed.
const rulesetJoin = `LEFT JOIN rulesets rs ON rs.ruleset = coalesce(sc.ruleset, v.ruleset)`

// BySHA256 returns the record for exact bytes.
func (st *Store) BySHA256(ctx context.Context, sha256 []byte) (*Record, error) {
	return st.record(ctx, `SELECT `+recordColumns+`
		FROM samples s
		LEFT JOIN names n ON n.id = s.name_id
		LEFT JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = $2
		LEFT JOIN scans sc ON sc.sample_id = s.id
		`+rulesetJoin+`
		`+descriptionJoin+`
		WHERE s.sha256 = $1`, sha256, atomscan)
}

// ByRelease returns the record for a package release. A release can hold
// several files; the one that fires at the tightest level is returned, then a
// clean one, then one with no level, newest scan first within each. Its files
// are those named for it and those first seen in another release
// (sample_releases); either way the record carries the release asked for.
//
// With an empty version it returns the newest file of the name: the last
// one hopper learned of.
func (st *Store) ByRelease(ctx context.Context, name, version string) (*Record, error) {
	if name == "" {
		return nil, ErrNotFound
	}
	const (
		columns = `SELECT ` + recordColumns + ` FROM names n `
		newest  = `JOIN samples s ON s.name_id = n.id`
		release = `CROSS JOIN LATERAL (
				SELECT id FROM samples WHERE name_id = n.id AND version = $3
				UNION SELECT sample_id FROM sample_releases WHERE name_id = n.id AND version = $3) f
			JOIN samples s ON s.id = f.id`
		rest = `
		JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = $2
		LEFT JOIN scans sc ON sc.sample_id = s.id
		` + rulesetJoin + `
		` + descriptionJoin + `
		WHERE n.name = $1 AND s.file_type IS DISTINCT FROM 'registry'`
	)
	if version == "" {
		return st.record(ctx, columns+newest+rest+` ORDER BY s.id DESC LIMIT 1`, name, atomscan) // samples_name, newest first
	}
	// A release holds a handful of files, so sorting them is cheaper than an
	// index that every rescan would have to maintain.
	r, err := st.record(ctx, columns+release+rest+`
		ORDER BY (CASE WHEN v.fires_at > -1 THEN 0 WHEN v.fires_at = -1 THEN 1 ELSE 2 END),
		         (CASE WHEN v.fires_at > -1 THEN v.fires_at ELSE 0 END),
		         `+successfulAnalysisAt+` DESC NULLS LAST, s.sha256 LIMIT 1`, name, atomscan, version)
	if err != nil {
		return nil, err
	}
	r.Version = version
	return r, nil
}

func (st *Store) record(ctx context.Context, query string, args ...any) (*Record, error) {
	var (
		r         Record
		scanned   *time.Time
		committed *time.Time
		engine    string
		raw       []byte
		ingested  time.Time
	)
	err := st.pool.QueryRow(ctx, query, args...).Scan(
		&r.ID, &r.SHA256, &r.Name, &r.Version, &r.Class, &r.Ruleset, &scanned, &engine, &r.FiresAt, &raw,
		&committed, &r.Feed, &r.Label, &r.LabelSource, &ingested, &r.Description, &r.Identity)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: lookup: %w", err)
	}
	r.IngestedAt = ingested.UTC()
	if err := r.analyzed(scanned, committed, engine, raw); err != nil {
		return nil, err
	}
	return &r, nil
}

// analyzed completes a record with its analysis: when it was last confirmed,
// when its ruleset was committed, the build that ran, and the verdict's
// summary.
func (r *Record) analyzed(scanned, committed *time.Time, engine string, raw []byte) error {
	if scanned == nil {
		return nil // the bytes are known; nothing has scanned them
	}
	if committed != nil {
		r.RulesetAt = committed.UTC()
	}
	r.Analyzed, r.ScannedAt, r.Engine = true, scanned.UTC(), engine
	if len(raw) == 0 {
		return nil
	}
	var s summary
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("store: sample %d: verdict summary: %w", r.ID, err)
	}
	if s.Cutoff != nil {
		r.DefaultFPR = s.Cutoff
	} else {
		r.DefaultFPR = s.DefaultFPR
	}
	if r.FiresAt == nil || assignsClass(s.By) {
		r.AssignedClass = r.Class
	}
	r.Engine, r.Reason, r.Findings = cmp.Or(engine, s.Engine), s.Reason, s.Top
	return nil
}
