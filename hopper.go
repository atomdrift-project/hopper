// Package hopper is a sample registry backed by PostgreSQL or SQLite.
//
// It stores binary samples, analysis results, and reverse engineering
// reports for the atomdrift malware detection pipeline.
//
// Use a postgres:// DSN for PostgreSQL, or a file path for SQLite.
//
//nolint:revive // max-public-structs: these are the package's core domain types (DB, Sample, Report, ClaimJob, WorkflowSample, etc.); they form a single cohesive public API and splitting them apart would harm discoverability, not clarity.
package hopper

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	cryptorand "crypto/rand"
	cryptosha256 "crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codeGROOVE-dev/fido"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/mattn/go-sqlite3" // register sqlite3 driver

	"github.com/atomdrift-project/hopper/pkgparse"
)

const skipBenignArchiveItem = "skip-benign-archive-item"

// maxArchiveMembers bounds how many members a single archive explosion will
// insert (see ExplodeArchiveMembers). Real archives — even large containers or
// monorepo tarballs — stay well under this; the cap exists so one oversized or
// crafted cleave result can't fan a single /v1/work/result into millions of rows.
const maxArchiveMembers = 100_000

// CriticalLevel is hopper's consumer-side cutoff between hostile and suspicious
// when deriving criticality from a v6 litmus envelope's `ml.l`. `l <= CriticalLevel`
// is hostile (fires at or below our critical line); `l > CriticalLevel` is
// suspicious (fired only at noisier operating points); `-1` is benign; `null` is
// [ClassUnknown] — the envelope states no level, which says nothing about the
// verdict and so is not read as one.
//
// L25 is our standard operating level — the level the model is currently
// deployed and calibrated at (scan's DEFAULT_SEVERITY_LEVEL); tightened from L50
// (2026-07) to the knee of the hostile curve, just below the sharp L30->L40 FP
// cliff. It lives in this single constant. The level is consumer-owned: this is
// only hopper's *default*, and any caller can override it per-query via
// [FeedQuery.CriticalLevel] (as scan's users do with `-l`), which the derivation honors.
const CriticalLevel = 25

// SuspiciousCeiling is the loosest fired-level (FP per 100M benigns) that still
// reads as suspicious. A firing at or below CriticalLevel is hostile; above
// CriticalLevel and up to (and including) SuspiciousCeiling is suspicious;
// anything looser is treated as benign informational noise rather than a
// suspicious verdict.
//
// Set to L3000 — an EXPERIMENTAL widening (2026-07) to surface as much of the
// weak-signal tail as the calibration curve supports (recall peaks at L4000 then
// collapses ~8pp at L5000, so L3000 is the loosest robustly-stable point). This
// overrides the prior L100 precision elbow from hopper's own fired-level analysis
// (L100 ~91% precision vs good, L250 ~31%; L250+ adds more false positives than
// true positives), so it knowingly re-admits a low-precision tail — re-measure
// the elbow and tighten back if the suspicious bucket floods. Mirrors scan's
// SUSPICIOUS_LEVEL_CEILING and promoter/prism's SuspiciousCeiling; keep the
// cross-repo group in sync.
const SuspiciousCeiling = 3000

// ClassUnknown is the criticality of a sample whose envelope states no verdict
// this package can read: no `class`, and no level in any live spelling.
//
// It is NOT hostile. The derivation returned 2 for this case for a long time,
// on the stated grounds that a missing level meant manual-threshold mode and
// manual mode meant hostile. The second half is untrue: scan's Model::decide
// returns no level for benign and suspicious verdicts in that mode exactly as
// it does for hostile ones, so the absent level says nothing about the verdict.
// Measured 2026-09-08, the guess was also nearly unused — 4 of 1,208 sampled
// level-less rows lacked an explicit class, the rest stating their verdict
// outright — while it silently convicted every envelope whose level a caller
// merely failed to parse.
//
// Negative so it orders below every real class: a consumer taking a maximum
// treats it as "no evidence" without special-casing, and one testing `>= 2`
// gets false. cyclotron reached the same value independently.
const ClassUnknown = -1

// LitmusClass derives a sample's criticality class (0=benign, 1=suspicious,
// 2=hostile, [ClassUnknown]=unstated) from its litmus envelope at the default
// [CriticalLevel] cutoff. It is the Go mirror of the SQL derivation
// (litmusClassSQL, litmusClassSQLiteExpr — keep them in sync): legacy envelopes
// carry 'class' directly; v6/v7 use 'lvl'/'l', the strictest grid level at which
// the file fires, and an archived envelope nests that under 'ml'. A negative
// level never fires (benign); <= CriticalLevel is hostile; <= SuspiciousCeiling
// is suspicious; looser is benign. A nil, empty, or unparseable result is
// benign — nothing was ever scored, which is a different fact from a scored
// sample whose verdict cannot be read.
func LitmusClass(result []byte) int {
	if len(result) == 0 {
		return 0
	}
	var env struct {
		Class *int `json:"class"`
		Lvl   *int `json:"lvl"`
		L     *int `json:"l"`
		ML    *struct {
			Lvl *int `json:"lvl"`
		} `json:"ml"`
	}
	if json.Unmarshal(result, &env) != nil {
		return 0
	}
	if env.Class != nil {
		return *env.Class
	}
	lvl := env.Lvl
	if env.ML != nil && env.ML.Lvl != nil {
		lvl = env.ML.Lvl
	}
	if lvl == nil {
		lvl = env.L
	}
	switch {
	case lvl == nil:
		return ClassUnknown
	case *lvl < 0:
		return 0
	case *lvl <= CriticalLevel:
		return 2
	case *lvl <= SuspiciousCeiling:
		return 1
	default:
		return 0
	}
}

// Pool labels, ordered by precedence: inconclusive = dual-use > bad > good >
// sighted > unknown. The legacy purgatory label has the same protected rank.
//
// "sighted" is a feed claim pending verification: an external threat feed
// named the package or hash (see the sightings ledger) but no independent
// evidence has confirmed it. Sighted samples are invisible to the training
// triage queues (which select bad/good/unknown exactly) and are promoted to
// bad only by promoter's corroboration rules. "unknown" remains the
// no-claims background pool.
//
// "inconclusive" means carefully reviewed without enough evidence for a firm
// verdict. "dual-use" means reviewed tooling with legitimate and malicious
// applications that make a binary training label inappropriate. Training must
// see both as neither good nor bad. They need no selector to achieve that —
// training selectors name the labels they want (label = 'good', label IN
// ('unknown','sighted')). The shared triage filter also limits selection to
// bad/good/unknown/sighted, including otherwise label-agnostic queues.
//
// Both rank above bad deliberately. The rank decides what a *re-observation*
// may overwrite (see sampleConflictUpdatePG), and parking a sample here is a
// human judgement that a later forager walk or feed claim must not silently
// undo. An explicit ruling still moves it out: /v1/triage/rulings writes the label
// through MoveLocation, which assigns directly and never consults the rank.
const (
	labelUnknown      = "unknown"
	labelSighted      = "sighted"
	labelGood         = "good"
	labelBad          = "bad"
	labelInconclusive = "inconclusive"
	labelDualUse      = "dual-use"
	labelPurgatory    = "purgatory" // legacy; accepted on input only
)

// Unknown-class storage roots. The root records workflow and storage tier; it
// is deliberately independent of the sample's classification label.
const (
	PoolIncoming      = "incoming"
	PoolPending       = "pending"
	PoolReview        = "review"
	PoolLegacyUnknown = "unknown"
)

// PoolInconclusive holds carefully reviewed samples without a firm verdict.
const PoolInconclusive = "inconclusive"

// PoolDualUse holds reviewed tooling with legitimate and malicious uses.
const PoolDualUse = "dual-use"

// PoolPurgatory is the legacy storage root, read as inconclusive during ingest.
//
// Deprecated: use PoolInconclusive for new placements.
const PoolPurgatory = "purgatory"

// CanonicalLabel translates the legacy purgatory spelling to inconclusive.
// Other labels pass through unchanged, including an empty label.
func CanonicalLabel(label string) string {
	if label == labelPurgatory {
		return labelInconclusive
	}
	return label
}

// ProvenanceSidecarSuffix is the suffix used by Forager's on-disk metadata
// sidecar. A physical location move treats the artifact and this sidecar as one
// unit even though only the artifact has a catalog location row.
const ProvenanceSidecarSuffix = ".forage.json"

// ReportTypeMissing marks a sample whose bytes a triage worker could not fetch
// — the row outlived its file, which happens by design on a mirror running with
// --dataset-incomplete, where markServeMissing deliberately does not set
// skip='missing'. It is keyed on the root sample (a member's parent), since the
// bytes that vanished are the archive's and every member shares their fate.
//
// The score-ranked queues need this because absence is otherwise undrainable:
// a processed sample leaves via its queue's report row, but an unfetchable one
// has no verdict to record, so it would hold its place at the top of a
// score-ordered window forever while real work queued behind it. Selectors
// treat the marker as expiring (see MissingRetry) rather than permanent, so a
// re-synced pool brings its samples back on its own.
//
// Because it is parent-keyed and reports.sha256 has a foreign key to
// samples.sha256, the selectors exclude members whose parent row is itself
// absent (an orphaned "!!" path) — otherwise the insert would violate the FK.
// Those members are unservable anyway (the API answers "parent not found"), so
// dropping them from selection is correct independent of the marker.
const ReportTypeMissing = "missing"

// MissingRetry is how long a ReportTypeMissing marker suppresses a sample.
// Long enough that a queue is not re-probing the same dead rows every cycle,
// short enough that bytes restored to an incomplete mirror are picked up
// without an operator having to clear anything.
const MissingRetry = 4 * 24 * time.Hour

// triagePerRouteK bounds each file_type's candidate window in TriageHighest /
// TriageLowest. K=10 covers the threshold-pinning band: a route's operating
// point is an interpolated quantile over its top benign scores, so the top
// ~10 are the files whose labels decide reported recall — and fixing #1
// simply promotes #2 into the window on the next pass. Small enough that 80+
// routes still fit one selection batch's ordering (every route's #1 sorts
// before any route's #2).
const triagePerRouteK = 10

// The highest queue's membership bar was a raw-probability floor
// (HighestScoreFloor = 0.999) from 2026-09-01 until 2026-09-02. It is now
// `lvl >= 0` -- see triageHighestRouteWhere, which records why a global
// probability floor cannot express "is this a false positive" across routes
// calibrated anywhere from 0.0100 to 0.9998.

// The two score-ranked queues' membership predicates, in one place each.
//
// These exist because highest and lowest are the queues with the most places
// that need to agree about what is in them: a per-route walk that selects from
// the population, a route enumeration that decides which walks to run, a
// SQLite mirror of both, and a depth that has to describe the same set. Every
// one of those was a separate hand-written spelling, and they had drifted --
// the route enumeration and the walk it fed disagreed about `path <> ”`, so
// the enumeration handed the walk routes it could only ever find empty.
//
// a is the table alias INCLUDING its trailing dot ("s0." on Postgres, "" where
// the SQLite mirror selects from an unaliased samples). created, fresh and
// missing are the dialect's placeholder spellings for the three time bounds,
// numbered by the caller. Nothing here is caller-controlled: every argument is
// a literal chosen at a call site in this package.
//
// The route predicates below are deliberately the membership predicate minus
// the per-row anti-joins -- a strict superset, so enumeration can never miss a
// route the walk would have served, and the parts it drops are the ones that
// cost a probe per row.
// lvl is the dialect's spelling of samples.lvl: a plain column on Postgres,
// where a trigger derives it, and a JSON extraction on SQLite, which has no such
// column (see litmusLvlSQLite).
func triageHighestWhere(a, lvl, created, fresh, missing string) string {
	return triageHighestRouteWhere(a, lvl, fresh) + `
		   AND ` + a + `created_at < ` + created + `
		   AND NOT EXISTS (SELECT 1 FROM reports r
		                   WHERE r.sha256 = CASE WHEN ` + a + `parent = '' THEN ` + a + `sha256 ELSE ` + a + `parent END
		                     AND (r.report_type = 'highest'
		                          OR (r.report_type = '` + ReportTypeMissing + `' AND r.created_at > ` + missing + `)))`
}

// triageHighestRouteWhere is what makes a file_type worth walking at all: the
// pool, a benign that actually FIRES, and a fresh enough analysis.
//
// "Fires" is `lvl >= 0` -- the sample reaches some level on azoth's grid, which
// is litmus's own answer using that route's calibrated policy. It is collimator's
// membership test for a false positive verbatim: show_false_positives takes
// label==0 rows matching _most_open_severity_level, i.e. those firing at the
// loosest level the grid expresses. A row that fires nowhere carries lvl = -1.
//
// This replaces a global `litmus_score >= 0.999` floor, which was wrong in a way
// that only a per-route view makes visible: azoth deploys elf at 0.9998 and
// clojure at 0.0100 (route_policies.md), so the floor silently excluded every
// route calibrated below it -- most of them -- from the queue that exists to find
// their false positives. A benign firing at L20000 on a low-resolution route is a
// real false positive at a real operating point; a raw probability of 0.5 on that
// same route may be well below its threshold and no false positive at all. Only
// the level knows which.
//
// What it does NOT do is make the bound route-comparable. LEVELS.md is explicit
// that the same level is a different true rate on different routes, because it is
// resolution-adjusted (floor_level = 1e8/n_benign); 72 of 110 routes cannot
// resolve their first false positive inside the grid at all. Route fairness comes
// from the per-route top-K below, exactly as it does in collimator, which runs
// its report once per route. A global level cutoff would reintroduce the same
// bias the score floor had.
//
// The freshness floor belongs here rather than only in the walk -- without it the
// enumeration yields every route that has ever scored, and a route whose rows are
// all stale costs a full scan to prove it has nothing.
func triageHighestRouteWhere(a, lvl, fresh string) string {
	return a + `label IN ('good', 'unknown') AND ` + a + `cleave_result IS NOT NULL AND ` + a + `skip = ''` +
		` AND ` + a + `path <> ''
		   AND ` + lvl + ` IS NOT NULL AND ` + lvl + ` >= 0
		   AND ` + a + `analyzed_at > ` + fresh + `
		   AND (` + a + `parent = '' OR ` + a + `path LIKE '%!!%')`
}

// litmusLvlSQLite spells samples.lvl for the dev backend, which carries no such
// column: SQLite recomputes it from litmus_result the same way
// samples_derive_litmus_score does, keeping every live spelling of the key.
//
// The nested `ml.lvl` comes first, matching the Postgres trigger. An archived
// envelope retains its outer {ml, llm} wrapper, and a reader that knows only
// the flat spellings finds no level in one — which is not "no level", it is a
// parse that stopped too early. Reading it as the former is how 26,851 benign
// samples came to be stored as hostile on the Postgres side.
//
// NOT the v4/v5 `level` key: measured 2026-09-08, it holds the same constant (3)
// across classes 0, 1 and 2, so it is a format marker and not a firing level.
// Those envelopes state their `class` outright, which is where their verdict
// comes from.
func litmusLvlSQLite(a string) string {
	return `CAST(COALESCE(json_extract(` + a + `litmus_result, '$.ml.lvl'), ` +
		`json_extract(` + a + `litmus_result, '$.lvl'), ` +
		`json_extract(` + a + `litmus_result, '$.l')) AS INTEGER)`
}

// triageLowestWhere is the mirror. It differs from highest in more than the
// comparison direction: the drain keys on the member's own sha (a bad archive's
// malice lives in a few files, so one ruling must not speak for the rest),
// and conflicted rows are excluded because pool reconciliation owns their label.
//
// It also keeps the member->parent existence probe that highest can do without.
// highest joins its collapsed root back to samples, so an orphan member drops
// out there for free; lowest returns the member itself and never touches the
// parent row, so without this probe it would hand out members the API cannot
// extract (a permanent 422, "parent not found") until something else drained
// them.
func triageLowestWhere(a, created, fresh, missing string) string {
	return triageLowestRouteWhere(a, fresh) + `
		   AND ` + a + `created_at < ` + created + `
		   AND (` + a + `parent = '' OR EXISTS (SELECT 1 FROM samples p WHERE p.sha256 = ` + a + `parent))
		   AND NOT EXISTS (SELECT 1 FROM reports r
		                   WHERE r.sha256 = ` + a + `sha256 AND r.report_type = 'lowest')
		   AND NOT EXISTS (SELECT 1 FROM reports r
		                   WHERE r.sha256 = CASE WHEN ` + a + `parent = '' THEN ` + a + `sha256 ELSE ` + a + `parent END
		                     AND r.report_type = '` + ReportTypeMissing + `' AND r.created_at > ` + missing + `)`
}

// triageLowestRouteWhere: see triageHighestRouteWhere. No score floor -- this
// queue's band is the BOTTOM of the range and its ceiling is the per-route K
// itself, so a floor here would have to be a ceiling and there is no measured
// value for one. The freshness floor still bounds the walk.
func triageLowestRouteWhere(a, fresh string) string {
	return a + `label = 'bad' AND ` + a + `cleave_result IS NOT NULL AND ` + a + `skip = ''` +
		` AND ` + a + `path <> ''
		   AND ` + a + `litmus_score IS NOT NULL
		   AND ` + a + `label_source != 'conflict'
		   AND ` + a + `analyzed_at > ` + fresh + `
		   AND (` + a + `parent = '' OR ` + a + `path LIKE '%!!%')`
}

// notableCrit is the cleave criticality floor for the stranded queue's
// member gate — 3 = "notable" in the shared severity ladder (mirrors
// collimator's traits.py CRIT_LEVELS; info=1..hostile=5). Members below it
// are inert content whose inherited-good label threatens nothing.
//
// Unused in a predicate since strandedMemberCrit replaced it as the member gate,
// but kept: it names level 3 in the shared ladder that suspiciousCrit and the
// literal 5s elsewhere are positioned against, and deleting it would leave that
// scale with a hole in the middle.
//
//nolint:unused // ladder definition; see the comment above
const notableCrit = 3

// suspiciousCrit is the cleave criticality floor for the popular queue — 4 =
// "suspicious" in the same ladder. One above notableCrit, and the gap is the
// whole point: "notable" means a finding worth recording, not a finding worth
// a human's attention, and on a popular package it is overwhelmingly ordinary
// behaviour that the detector is right to note and wrong to escalate.
//
// Measured before it was raised here: of 68,288 samples of ranked packages at
// max_crit >= 3, 62,636 (92%) were notable-only, against 4,695 suspicious and
// 957 hostile. The split was also lopsided by ecosystem — javascript and crates
// supplied 69% of the rows and 8.6% of the suspicious ones — so the bar was
// mostly buying a very large queue of very popular, very boring packages.
//
// That queue is expensive in a way the others are not: cyclotron runs it on the
// deep provider chain AND stands every other sample queue down while it has
// work, so its length is the whole fleet's latency. At >= 3 the backlog was
// ~80 days of that; at >= 4 it is about a week.
const suspiciousCrit = 4

// strandedMemberCrit is the stranded queue's member gate, raised from
// notableCrit to suspiciousCrit on 2026-09-01 to bound the queue.
//
// The measured effect is drastic and worth stating plainly: 18,962 members
// qualified at >= 3 and 68 at >= 4, so 99.6% of the population is notable-only.
// That mirrors what raising the popular queue's floor found (92% notable-only)
// and points at the same cause -- "notable" is a finding worth recording, not
// one worth a pass.
//
// But the prior here is NOT the same as popular's, and that is the risk. These
// members sit inside archives already convicted as malware, carrying a benign
// label inherited from before that conviction. A notable finding on a popular
// package is overwhelmingly ordinary behaviour; a notable finding inside known
// malware might be a payload our traits are simply weak on. Raising the gate
// leaves those members labelled benign and unexamined, which is the exact
// failure the queue exists to catch. Revisit if relabel rates on this queue
// fall to nothing.
const strandedMemberCrit = suspiciousCrit

// strandedInnerScan bounds TriageStranded's member walk before the collapse
// to parent archives — same role highestInnerScan used to play; the stranded
// population is small (~tens of thousands) and score-concentrated, so this
// comfortably fills any batch of distinct archives.
const strandedInnerScan = 1000

// triageStrandedWhere is the stranded queue's membership predicate: a
// good-labelled archive MEMBER, carrying real findings, whose benign label was
// inherited before its parent was convicted and never individually reviewed.
//
// One definition, four readers — the archive selector collapses these to their
// parent, the depth counts them as they are, and both have a SQLite mirror.
//
// Unlike the score-ranked pair's builders this takes no alias: every reader
// selects FROM samples m, because the archive shape needs an alias for its
// inner scan and the population shape matches it so the two read identically.
// created and missing are the dialect's placeholder spellings for the two time
// bounds, in the caller's own numbering.
//
// label_source NOT LIKE 'cyclotron:%' excludes members whose good label came
// from an individual review: the lowest queue's acquittals are correct state,
// not stranded inheritance.
func triageStrandedWhere(created, missing string) string {
	return `m.label = 'good' AND m.cleave_result IS NOT NULL AND m.skip = ''
		   AND m.parent != '' AND m.path LIKE '%!!%'
		   AND m.score > 0 AND m.max_crit >= ` + strconv.Itoa(strandedMemberCrit) + `
		   AND m.label_source NOT LIKE 'cyclotron:%'
		   AND m.created_at < ` + created + `
		   AND EXISTS (SELECT 1 FROM samples p WHERE p.sha256 = m.parent AND p.label = 'bad')
		   AND NOT EXISTS (SELECT 1 FROM reports r
		                   WHERE r.sha256 = m.sha256 AND r.report_type = 'stranded')
		   AND NOT EXISTS (SELECT 1 FROM reports r
		                   WHERE r.sha256 = m.parent
		                     AND r.report_type = '` + ReportTypeMissing + `' AND r.created_at > ` + missing + `)`
}

// CascadeDemoteScore is the minimum cleave risk score (samples.score) an
// unlabeled archive member must carry to be demoted alongside a bad parent.
// A bad archive's malice lives in a few members, not every file; shared benign
// content (READMEs, licenses, popular vendored deps) scores below this and is
// left untouched so one bad archive cannot poison content it shares with
// thousands of clean ones. Promotion has no such floor: a clean archive vouches
// for all of its members.
const CascadeDemoteScore = 30

// cascadeBackfillLogEvery is how often (in archives processed) CascadeBackfill
// emits a progress log line during each pass.
const cascadeBackfillLogEvery = 1000

// cascadeSource is the label_source stamped on members demoted by [DB.CascadeLabel]
// because their archive parent was marked bad. It encodes the parent so a later
// promotion of that same parent can find and revert exactly the members it
// demoted. A member demoted via two bad parents records only the most recent;
// reverting the older parent then leaves it good even though the other parent
// still considers it bad. That cross-parent imprecision is accepted.
func cascadeSource(parentSHA256 string) string { return "cascade:" + parentSHA256 }

// Label-related skip reasons and label sources managed by the pool-precedence
// resolution. Other skip reasons (corrupt/encrypted/missing/unsupported/
// replaced/empty_path/skip-benign-archive-item) are "hard" and never cleared
// by relabeling.
const (
	skipMisclassified   = "misclassified" // marker contradicts the pool directory
	skipConflict        = "conflict"      // same SHA256 asserted in both good/ and bad/
	labelSourceMarker   = "marker"        // label flipped by a .BENIGN/.BAD marker
	labelSourceConflict = "conflict"      // label forced to bad by a good+bad conflict
)

// logLabelTransition emits a structured log line for a top-level label change
// that the upsert is about to apply, categorized by classifyLabelTransition.
// No-op when the label is unchanged.
func logLabelTransition(sha, path, stored, storedSrc, storedSkip, in, inSrc string) {
	category, from, to := classifyLabelTransition(stored, storedSrc, storedSkip, in, inSrc)
	switch category {
	case "conflict":
		slog.Warn("label conflict good+bad", "sha256", sha, "path", path,
			"stored", from, "incoming", in, "resolved", to)
	case "rehabilitated":
		slog.Info("marker cleared, label rehabilitated", "sha256", sha, "path", path,
			"from", from, "to", to)
	case "promoted":
		slog.Info("label promoted", "sha256", sha, "path", path, "from", from, "to", to)
	default:
		// Empty category → nothing log-worthy changed.
	}
}

// labelRank orders pool labels for precedence resolution: inconclusive and
// dual-use equally outrank bad, good, sighted, and unknown. It decides whether a
// re-observation promotes a sample. A feed claim (sighted) never overrides a
// verified good or bad label, and nothing observed on a walk overrides an
// reviewed ruling. Equal ranks cannot overwrite each other on re-observation.
// Keep in sync with labelRankSQL.
func labelRank(label string) int {
	switch label {
	case labelInconclusive, labelDualUse, labelPurgatory:
		return 4
	case labelBad:
		return 3
	case labelGood:
		return 2
	case labelSighted:
		return 1
	default:
		return 0
	}
}

// labelRankSQL renders labelRank as a SQL CASE expression over the given
// column reference. It is interpolated (never parameterized — col is always a
// compile-time constant) into the upsert/relabel statements in pg.go and
// sqlite.go so the precedence order cannot drift between Go and SQL.
func labelRankSQL(col string) string {
	return "(CASE " + col + " WHEN 'inconclusive' THEN 4 WHEN 'dual-use' THEN 4 " +
		"WHEN 'purgatory' THEN 4 WHEN 'bad' THEN 3 " +
		"WHEN 'good' THEN 2 WHEN 'sighted' THEN 1 ELSE 0 END)"
}

// classifyLabelTransition mirrors the ON CONFLICT label-resolution rules (see
// insertSampleBatchSQLite / insertBatchStagingInsert) for a top-level
// (parent=”) re-observation. It is logging-only: the authoritative write
// happens in the upsert SQL, which compares against the live row and is
// therefore race-safe under concurrent per-directory pipelines. It returns the
// transition category ("" when nothing log-worthy changes) and the from/to
// labels. stored* is the existing row; in*/inSrc is the incoming (already
// marker-processed) pool observation.
func classifyLabelTransition(stored, storedSrc, storedSkip, in, inSrc string) (category, from, to string) {
	if labelRank(stored) == 4 {
		return "", "", ""
	}
	switch {
	case inSrc == labelSourceMarker:
		// Rule 1: a contradicting marker is present; Go already logged it.
		return "", "", ""
	case storedSrc == labelSourceMarker:
		// Rule 2: stored row is a marker quarantine but no marker is present
		// now (removed or the file moved pools) → the directory governs again.
		if stored == in && storedSkip != skipMisclassified {
			return "", "", ""
		}
		return "rehabilitated", stored, in
	case (stored == labelGood && in == labelBad) || (stored == labelBad && in == labelGood):
		// Rule 3: the same SHA256 is asserted good in one pool and bad in
		// another → resolve to bad and quarantine for review.
		return "conflict", stored, labelBad
	case labelRank(in) > labelRank(stored):
		// Rule 4: a higher-rank pool placement promotes the label.
		return "promoted", stored, in
	default:
		// Rule 5: no change (incoming does not outrank the stored label).
		return "", "", ""
	}
}

// nulSentinel stands in for a JSON NUL (\u0000) in stored data. PostgreSQL's
// JSONB cannot represent the null character, so rather than drop it (lossy) we
// substitute this Private-Use code point on write and restore it on read (see
// restoreNULs), so a NUL survives the storage round-trip. U+E000 never appears
// in well-formed analysis output; a literal U+E000 in the input is the one
// reserved character and is read back as NUL. Encoding is idempotent: the
// sentinel contains no \u0000 / \xNN, so re-running sanitizeJSONB over
// already-encoded data is a no-op, keeping the read-modify-write backfill paths
// safe.
const nulSentinel = "\uE000"

// sanitizeJSONB makes JSON storable in PostgreSQL's strict JSONB:
//   - \u0000 / \x00 (NUL): encoded to nulSentinel; PG JSONB can't hold a null
//     character. restoreNULs reverses this on read.
//   - \xNN (other hex escapes): rewritten to \u00NN; \xNN is not valid JSON.
//     One-way: it fixes malformed cleave output, there is nothing to restore.
//
// Both are common in malware analysis output where cleave reports binary strings
// as-is. Only single-backslash sequences are touched; \\u0000 and \\xNN (escaped
// backslash + literal text) are left intact.
func sanitizeJSONB(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	needsHex := bytes.Contains(b, []byte(`\x`))
	needsNull := bytes.Contains(b, []byte(`\u0000`))
	if !needsHex && !needsNull {
		return b
	}

	// Single pass: scan for backslash sequences, rewriting as needed.
	// We track whether the current backslash is escaped (preceded by \).
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' || i+1 >= len(b) {
			out = append(out, b[i])
			continue
		}

		next := b[i+1]
		switch {
		case next == '\\':
			// Escaped backslash — emit both and skip ahead so the
			// second \ is not treated as starting a new escape.
			out = append(out, '\\', '\\')
			i++

		case next == 'x' && needsHex && i+3 < len(b) && isHex(b[i+2]) && isHex(b[i+3]):
			// \xNN → \u00NN; \x00 is a NUL, encoded to the sentinel.
			if b[i+2] == '0' && b[i+3] == '0' {
				out = append(out, nulSentinel...)
				i += 3
			} else {
				out = append(out, `\u00`...)
				out = append(out, b[i+2], b[i+3])
				i += 3
			}

		case next == 'u' && needsNull && i+5 < len(b) && b[i+2] == '0' && b[i+3] == '0' && b[i+4] == '0' && b[i+5] == '0':
			// \u0000 (NUL): PG JSONB can't store it; encode to the sentinel.
			out = append(out, nulSentinel...)
			i += 5

		default:
			out = append(out, b[i])
		}
	}
	return out
}

// restoreNULs reverses the nulSentinel substitution sanitizeJSONB applies on
// write: each sentinel code point becomes a JSON NUL escape again. It is the
// read half of the column-boundary codec and a no-op on data carrying no
// sentinel (including everything written before the codec existed).
func restoreNULs(b []byte) []byte {
	if !bytes.Contains(b, []byte(nulSentinel)) {
		return b
	}
	return bytes.ReplaceAll(b, []byte(nulSentinel), []byte(`\u0000`))
}

func randomSHA256Pivot() string {
	var b [32]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		sum := cryptosha256.Sum256([]byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
		return hex.EncodeToString(sum[:])
	}
	return hex.EncodeToString(b[:])
}

// compactCleaveResultForStorage shrinks an archive's stored cleave result for
// the parent row. It runs the result's `raw` section through [Split], which keeps
// the container in full and replaces every embedded member with a lightweight
// reference; the members' full analysis is stored separately by
// [DB.ExplodeArchiveMembers] and rejoined on read by [Reassemble]. A non-archive
// result is returned verbatim.
//
// On top of Split's structural decomposition this applies the storage policy:
// normalize the member list under the v8 "files" key, bound it by
// maxArchiveMembers (the excess reported as "omitted_files" rather than stored,
// so a pathological member count can't bloat the row), and mark the row
// "truncated" so the read path knows to rehydrate.
func compactCleaveResultForStorage(result []byte) []byte {
	if len(result) == 0 {
		return result
	}
	parent, members, err := splitParentOnly(mustMarshal(map[string]json.RawMessage{"raw": json.RawMessage(result)}))
	if err != nil || members == 0 {
		return result // unparseable or not an archive: store verbatim
	}
	top, err := decodeObject(parent)
	if err != nil {
		return result
	}
	rawObj, err := decodeObject(top["raw"])
	if err != nil {
		return result
	}

	// Normalize the member list under the v8 "files" key (Split preserves
	// whichever alias the input used).
	files := rawObj["files"]
	if len(files) == 0 {
		files = rawObj["fs"]
	}
	delete(rawObj, "fs")

	var entries []json.RawMessage
	if json.Unmarshal(files, &entries) != nil {
		return result
	}
	kept := entries[:0]
	members, omitted := 0, 0
	for _, e := range entries {
		obj, derr := decodeObject(e)
		isMember := derr == nil && entryDepth(obj) > 0
		if isMember && members >= maxArchiveMembers {
			omitted++
			continue
		}
		if isMember {
			members++
		}
		kept = append(kept, e)
	}

	rawObj["files"] = mustMarshal(kept)
	rawObj["truncated"] = json.RawMessage(`true`)
	if omitted > 0 {
		rawObj["omitted_files"] = mustMarshal(omitted)
	} else {
		delete(rawObj, "omitted_files")
	}
	return mustMarshal(rawObj)
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// LEGACY: the tables schemaPG and schemaSQLite create are to be dropped on
// 2027-01-01 (decided 2026-11-28); the verdict schema (store/schema.sql)
// replaces them. PLAN_TODO.md, "Legacy tables", lists what still reads them.
// The marker lives here, not in schema.sql, because that file's text is its
// migration id (migrationID): any edit, a comment included, re-runs it on
// every legacy database.
//
//go:embed schema.sql
var schemaPG string

//go:embed schema_sqlite.sql
var schemaSQLite string

// ErrNotFound is returned when a query matches no rows.
var ErrNotFound = errors.New("hopper: not found")

// DB is a connection to the sample registry.
// Backed by either PostgreSQL (pool) or SQLite (lite).
type DB struct {
	pool             *pgxpool.Pool
	lite             *sql.DB
	lookup           *fido.Cache[string, *Sample]
	records          *fido.Cache[string, *cachedRecord]
	recordKeys       *recordIndex
	cacheMemory      atomic.Pointer[cacheMemorySnapshot]
	backfillProgress atomic.Pointer[BackfillProgressFn]
	// app is a string, so it ends the GC's pointer-scan region rather than
	// sitting in the middle of it: its length word is the first eight bytes
	// the collector no longer has to walk. Hence last of the pointer-bearing
	// fields, ahead of the pointer-free counters.
	app                   AppName
	lookupCounts          lookupCounters
	recordCounts          recordCounters
	corroborationCounts   corroborationCounters
	cacheMemoryAttempt    atomic.Int64
	cacheMemoryRefreshing atomic.Bool
	// replicaIndexPolicy makes migrations build a logical replica's legacy
	// index set. See SetReplicaIndexPolicy.
	replicaIndexPolicy bool
}

// BackfillProgressFn reports per-batch progress during Backfill. current is
// rows updated so far; total is the upfront candidate count (0 if unknown).
type BackfillProgressFn func(current, total int64)

// SetBackfillProgress installs an optional callback invoked after each
// backfill batch completes. Pass nil to clear. Safe to call concurrently
// with Backfill, but typically set once before Migrate / Backfill runs.
func (db *DB) SetBackfillProgress(fn BackfillProgressFn) {
	if fn == nil {
		db.backfillProgress.Store(nil)
		return
	}
	db.backfillProgress.Store(&fn)
}

func (db *DB) reportBackfill(current, total int64) {
	if p := db.backfillProgress.Load(); p != nil {
		(*p)(current, total)
	}
}

// Sample is a binary in the registry.
type Sample struct {
	Gauntlet        *GauntletEvidence `json:",omitempty"`
	CreatedAt       time.Time
	UpdatedAt       time.Time
	FetchedAt       *time.Time
	MarkerMtime     *time.Time
	Mtime           *time.Time
	LastErrorAt     *time.Time
	FirstAnalyzedAt *time.Time
	AnalyzedAt      *time.Time
	PURLBase        string
	Elements        string
	Package         string
	// RegistryTitle/RegistryDescription (with RegistryDownloads below) are
	// the marketplace display title, capped short description, and install
	// count from the provenance sidecar's registry record, extracted at
	// query time. Populated only by FeedSamples and SampleBySHA256.
	RegistryTitle       string
	RegistryDescription string
	// TopTraits is the JSON []TopTrait column: the sample's few strongest
	// suspicious+ trait ids, derived on every result write (PG trigger /
	// ParseCleaveResult). "" when nothing reaches the bar or for rows
	// written before the column existed (healed by backfill).
	TopTraits       string
	SHA256          string
	Filename        string
	FileType        string
	Label           string
	LabelSource     string
	Path            string
	Status          string
	Note            string
	CanonicalSHA256 string
	Parent          string
	// LocationRel is the edge type of this sample's Path observation to
	// Parent, mirroring cleave's `rel` ("", "fetched", "unpacked",
	// "registry" — see SampleLocation.Rel). It rides into sample_locations
	// only; the samples table does not store it.
	LocationRel   string
	Skip          string
	Formula       string
	Version       string
	TraitsVersion string
	Domain        string
	URL           string
	Ecosystem     string
	Feed          string
	// Source is the original producer recorded when this sample was inserted.
	// Result refreshes and re-observations preserve it.
	Source string
	// TraitGraph is the sample's trait dependency graph, capped and stored as
	// JSON []TraitNode (samples.trait_graph). It rides in the feed projection
	// so a feed row can draw the same picture the detail page draws, without
	// detoasting cleave_result.
	TraitGraph        string
	CleaveResult      []byte
	LitmusResult      []byte
	LLMResult         []byte
	Provenance        []byte
	RegistryDownloads int64
	LitmusScore       float64
	ID                int64
	SizeBytes         int64
	Score             int
	MaxCrit           int
	SuspiciousCount   int
	// Corroborated mirrors the samples.corroborated column: an external threat
	// feed has cited this sample's sha256 or purl_base. Populated by the feed
	// and detail read paths (FeedSamples / SampleBySHA256, which select the
	// registry extras); per-source detail comes from SightingsFor.
	Corroborated bool
}

// restoreJSONB reverses the write-time nulSentinel substitution on a sample's
// JSON columns, so a Sample read from the DB carries the same NUL bytes the
// analyzer emitted — the read half of the column-boundary codec whose write half
// is [sanitizeJSONB]. The TEXT columns [Sample.scrubNULs] strips are not
// restored: those NULs are irrecoverably dropped (PG TEXT cannot hold them) and
// are metadata noise, not analysis content.
func (s *Sample) restoreJSONB() {
	s.CleaveResult = restoreNULs(s.CleaveResult)
	s.LitmusResult = restoreNULs(s.LitmusResult)
	s.LLMResult = restoreNULs(s.LLMResult)
	s.Provenance = restoreNULs(s.Provenance)
}

// scrubNULs removes embedded NUL bytes (0x00) from a sample's TEXT fields.
// PostgreSQL stores text as C strings and rejects an embedded 0x00 with
// SQLSTATE 22021 ("invalid byte sequence for encoding UTF8"); a malformed
// archive member whose path or filename carries one would otherwise fail every
// INSERT/COPY for that sample — and, because the failure is deterministic, the
// worker would retry it forever. A NUL is never legitimate filesystem
// metadata, so dropping it is safe. The JSONB result columns are handled
// separately by [sanitizeJSONB]; SHA256 is validated as hex upstream.
func (s *Sample) scrubNULs() {
	fields := []struct {
		p    *string
		name string
	}{
		{&s.Source, "source"},
		{&s.Feed, "feed"},
		{&s.Ecosystem, "ecosystem"},
		{&s.Filename, "filename"},
		{&s.Label, "label"},
		{&s.LabelSource, "label_source"},
		{&s.Path, "path"},
		{&s.Status, "status"},
		{&s.Parent, "parent"},
		{&s.Skip, "skip"},
		{&s.Elements, "elements"},
		{&s.URL, "url"},
		{&s.Domain, "domain"},
		{&s.Package, "package"},
		{&s.Version, "version"},
	}
	for _, f := range fields {
		if strings.IndexByte(*f.p, 0) < 0 {
			continue
		}
		*f.p = strings.ReplaceAll(*f.p, "\x00", "")
		slog.Warn("scrubbed NUL byte from sample text field",
			"sha256", s.SHA256, "field", f.name)
	}
}

// SampleLocation is one observation of a sample at a particular path. A
// single sha256 can have many locations — the same jQuery.min.js shows up
// in thousands of npm packages, the same stub in many droppers — so path /
// source / feed / parent are per-observation, not per-content. The row is
// upsert-keyed on (sha256, path): re-observing the same pair preserves its
// original source, refreshes mutable metadata, and writes nothing when nothing
// changed. A missing source can be filled by a later observation.
//
// LastSeenAt is no longer maintained — it is set once on insert and never
// bumped. Re-stamping it on every walk rewrote nearly the whole table each
// pass and swamped the logical replicas; see locationChangedPG. It survives
// only as a stable sort key, so treat it as "first seen", not "last seen".
type SampleLocation struct {
	FirstSeenAt  time.Time
	LastSeenAt   time.Time
	Mtime        *time.Time
	SHA256       string
	Path         string
	ParentSHA256 string // sha of the archive this observation was extracted from; "" if top-level
	// Rel is the edge type to ParentSHA256, mirroring cleave's `rel`:
	// "" for an ordinary contained member, "fetched" for content retrieved
	// over the network from a reference the parent declares (never actually
	// inside it), "unpacked" for a transform product (UPX, base64),
	// "registry" for a provenance sidecar. "" on rows predating the column.
	Rel      string
	Filename string
	// Source records what INSERTED this row (not its collector feed, which is
	// Feed). Collector direct-inserts are "forager"/"upload"; rows hopper itself
	// materializes while ingesting the sample tree use SourceFilesystem or
	// SourceExploded. "harvest" persists on legacy pre-rename rows. Queries span
	// every Source value rather than filtering to one — see FeedQuery.Source="".
	Source    string
	Feed      string
	Ecosystem string
	ID        int64
}

// RetiredSampleLocation is an append-only record of a location removed from
// the active ledger. Managed moves and missing-file pruning retain the old
// path here so physical provenance is not lost when sample_locations changes.
//
// The embedded location must come first (an embedded field cannot be ordered
// among the plain ones), which costs 8 pointer bytes over what fieldalignment
// would pick: SampleLocation's own trailing scalar lands mid-struct here.
type RetiredSampleLocation struct { //nolint:govet // fieldalignment: see above
	SampleLocation

	RetiredAt     time.Time
	Reason        string
	SuccessorPath string
}

// Source values for rows hopper materializes itself, as distinct from a
// collector's direct insert ("forager") or an interactive upload ("upload"):
//   - SourceFilesystem: a top-level file the load-walk found on disk that no
//     collector had inserted (e.g. the bespoke bad-feed corpora, which write
//     bytes+sidecars but do not direct-insert).
//   - SourceExploded: an archive member hopper extracted; the parent lineage is
//     kept in Parent, so the member's own Source names its immediate producer.
//
// Legacy rows written before the collector rename carry "harvest"; it is not
// re-emitted. Consumers must not exclude these values — reports span all
// sources (FeedQuery.Source=="") so hopper-materialized rows are never dropped.
const (
	SourceFilesystem = "fs"
	SourceExploded   = "x"
)

// Rel is the edge type from a sample to its parent, mirroring cleave's `rel`.
// It answers one question: does the parent *contain* these bytes, or did it
// merely *point at* them?
//
// The two are routinely conflated, and every consequence of that is a bug. A
// contained member can be recovered from its parent's bytes and shares its
// provenance. A referenced artifact was fetched from somewhere else entirely —
// it carries its own identity, its own verdict, and is inside nothing.
type Rel string

const (
	// RelContained is an ordinary archive member: the parent's bytes contain it.
	RelContained Rel = ""
	// RelUnpacked is a transform product (decompressed, decoded, unpacked) —
	// derived from the parent's bytes, so still recoverable from them.
	RelUnpacked Rel = "unpacked"
	// RelFetched is content retrieved over the network from a locator the parent
	// declares. Never inside the parent.
	RelFetched Rel = "fetched"
	// RelRegistry is a provenance sidecar *about* the parent — a registry record,
	// not content the parent contains.
	RelRegistry Rel = "registry"
)

// IsContainment reports whether this edge claims the parent's bytes contain (or
// derive) the child's. Only a containment edge licenses the things containment
// implies: reassembling the child from its parent, inheriting the parent's
// label, or describing the child as "found in" that archive. A reference edge
// makes no such claim.
func (r Rel) IsContainment() bool {
	return r == RelContained || r == RelUnpacked
}

// containmentRelsSQL is [Rel.IsContainment] as a SQL literal list, for queries
// that must make the same distinction. TestContainmentRelsSQLMatchesPredicate
// asserts the two agree, so neither can drift.
const containmentRelsSQL = `('', 'unpacked')`

// uncontainedSQL matches the samples no archive contains — the artifacts that
// stand on their own and are worth judging, labelling, and listing as
// themselves. A fetched dependency qualifies: some package named it, but nothing
// contains it, and it has its own author, registry entry, and verdict.
//
// `parent = ”` alone is close but not exact: a file submitted standalone and
// later found inside an archive keeps an empty parent, because the conflict
// clauses deliberately refuse to let a member rewrite a standalone row's
// identity. (Filling parent there is not an option — handleFile routes any row
// with a parent through archive extraction, so it would stop serving bytes that
// are sitting right there on disk. See TestExplodeDoesNotClobberWalkerPath.) The
// ledger settles it, and a child can have several parents, so the ledger is the
// only place that can.
//
// Use this where the result set is bounded. The subquery costs a probe per
// candidate row, which a LIMIT-ed page can afford; uncontainedCountSQL is for
// where it cannot.
const uncontainedSQL = `parent = '' AND NOT EXISTS (
	SELECT 1 FROM sample_locations sl
	 WHERE sl.sha256 = samples.sha256
	   AND sl.parent_sha256 <> ''
	   AND sl.rel IN ` + containmentRelsSQL + `)`

// uncontainedCountSQL is uncontainedSQL for count(*), which has no LIMIT to stop
// it early: the subquery would probe the ledger once per top-level row, across a
// table headed for 500M, on every page render. It also forfeits the six partial
// indexes predicated on `parent = ”` — see idx_samples_eco_top_created, whose
// comment records that matching their constant predicates is what makes the
// count an index-only scan and the difference between sub-second and
// multi-second on a large ecosystem. A subquery can never appear in a partial
// index predicate, so precision here costs the index outright.
//
// So the count trades exactness for a bounded plan: it over-counts by the
// standalone-and-also-in-an-archive rows that uncontainedSQL excludes from the
// page itself. That population is small, the error is in the total rather than
// in what anyone reads, and the alternative is the most expensive query in the
// system. Displayed rows stay exact.
//
// Postgres only. The SQLite backend shares one WHERE between its page and count
// queries and keeps the precise form: it backs tests and small deployments,
// where the probe costs nothing and exactness is worth more than a plan. The
// divergence is a marginal over-count on Postgres, never a difference in which
// rows are returned.
const uncontainedCountSQL = `parent = ''`

// containmentColumns projects an observation onto the two samples columns that
// are containment claims rather than facts about the artifact itself:
//
//	parent — "this archive contains these bytes"
//	path   — "the bytes are at this location on disk"
//
// Only a containment edge supports either. A referenced artifact — a fetched
// dependency, a registry sidecar — was *named* by its parent, not contained by
// it: nothing can extract it from that archive, and hopper may hold no bytes for
// it at all until whoever fetched it uploads them. So both come back empty, and
// the observation is recorded in sample_locations, where every edge belongs and
// where the reference stays visible as "referenced by" rather than "found in".
//
// This is the single definition of that projection, and every writer of a
// samples row goes through it — so a reference cannot be recorded as a member by
// forgetting a rule. TestNoWriterRecordsAReferenceAsAMember covers each entry
// point; TestContainmentInvariantHolds is the standing assertion over the data.
//
// Empty columns are safe against re-observation: the ON CONFLICT clause fills
// path only when the incoming one is non-empty, so a later upload carrying real
// bytes heals the row and nothing ever blanks it back.
func containmentColumns(s *Sample) (parent, path string) {
	if !Rel(s.LocationRel).IsContainment() {
		return "", ""
	}
	return s.Parent, s.Path
}

// WorkflowSnapshot is the compact operational view used by Hopper dashboards.
type WorkflowSnapshot struct {
	Health        WorkflowHealth
	Backlogs      []WorkflowBacklog
	LatestAdded   []WorkflowSample
	LatestReady   []WorkflowSample
	OldestPending []WorkflowSample
}

// WorkflowHealth summarizes freshness and queue state across the ingest →
// analysis → Prism-ready pipeline.
type WorkflowHealth struct {
	LatestAdded    time.Time
	LatestUpdated  time.Time
	LatestAnalyzed time.Time
	LatestReady    time.Time
	PendingCleave  int64
}

// WorkflowBacklog groups pending work by source/feed/ecosystem.
type WorkflowBacklog struct {
	OldestPending time.Time
	NewestPending time.Time
	Source        string
	Feed          string
	Ecosystem     string
	PendingCleave int64
}

// WorkflowSample is a light sample row for dashboard recency tables.
type WorkflowSample struct {
	CreatedAt       time.Time
	UpdatedAt       time.Time
	AnalyzedAt      *time.Time
	FirstAnalyzedAt *time.Time
	SHA256          string
	Source          string
	Feed            string
	Ecosystem       string
	Filename        string
	Path            string
	HasCleave       bool
	HasLitmus       bool
	Criticality     int
}

// Report is an analysis report produced by cyclotron.
type Report struct {
	EvidenceKey string
	CreatedAt   time.Time
	SHA256      string
	Type        string // "re", "gap", "fpr", "second" (completed second-opinion review; TriageSecondOpinion anti-joins on it)
	Content     string
	Provider    string
	ID          int64
	DurationMS  int
}

// TopTrait is one entry in a sample's top_traits column: a suspicious-or-worse
// trait id with its criticality level. The column stores up to three as a
// compact JSON array (`[{"id":"objectives/exfil/dns-tunnel","crit":5}]`, ""
// when none reach the bar) so the feed can name a row's headline traits
// without touching the cleave blob. Derived on write by the PG trigger and by
// ParseCleaveResult for the SQLite path — keep the two in sync.
type TopTrait struct {
	ID   string          `json:"id"`
	Dep  json.RawMessage `json:"dep,omitempty"`
	Crit int             `json:"crit"`
}

// topTraitLimit caps the top_traits column at the few chips the feed renders.
const topTraitLimit = 3

// TraitNode is one entry in a sample's trait_graph column: a trait id, its
// criticality, and the ids of the traits a composite rule required. Edges name
// ids rather than array indices on purpose — the column is capped, and an
// index into a truncated array would point at the wrong trait, while an id
// that did not survive the cap is simply a dangling edge the reader drops.
type TraitNode struct {
	ID   string   `json:"id"`
	Uses []string `json:"u,omitempty"`
	Crit int      `json:"c"`
}

// traitGraphLimit caps the trait_graph column. Renderers budget well below
// this (prism draws at most 30 atoms on a detail card and 16 in a feed row),
// so the cap costs nothing visible while keeping the column small enough to
// ride along in the feed projection — which is the whole point: the feed and
// the detail page draw one another's picture only if they read one another's
// data.
const traitGraphLimit = 48

// traitGraphNodes reads the dependency graph off a file's traits. The graph
// reaches further down than the top-trait chips do: a composite's dependencies
// are often ordinary traits, and a picture of a rule without them is a rule
// pointing at nothing. Edges are recorded by id, since the encoder caps the
// list and an index into a capped array names the wrong trait.
func traitGraphNodes(traits []cleaveTraitEntry) []TraitNode {
	var graph []TraitNode
	for i := range traits {
		t := &traits[i]
		level := t.Level
		if level == 0 {
			level = t.OldLevel
		}
		id := firstNonEmptyStr(t.ID, t.OldID)
		if level < 2 || id == "" {
			continue
		}
		node := TraitNode{ID: id, Crit: level}
		for _, u := range t.Uses {
			if u < 0 || u >= len(traits) {
				continue // a stale index names a trait this report does not carry
			}
			if to := firstNonEmptyStr(traits[u].ID, traits[u].OldID); to != "" {
				node.Uses = append(node.Uses, to)
			}
		}
		graph = append(graph, node)
	}
	return graph
}

// encodeTraitGraph renders the trait_graph column: the strongest traits and
// the dependency edges between them, as compact JSON — "" when none qualify.
// Ordered by criticality then by the order cleave emitted, matching the
// trigger's ORDER BY so the two paths produce the same column.
func encodeTraitGraph(nodes []TraitNode) string {
	if len(nodes) == 0 {
		return ""
	}
	slices.SortStableFunc(nodes, func(a, b TraitNode) int { return b.Crit - a.Crit })
	if len(nodes) > traitGraphLimit {
		nodes = nodes[:traitGraphLimit]
	}
	// Edges to traits the cap dropped are pruned here rather than left for
	// every reader to filter.
	kept := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		kept[n.ID] = true
	}
	for i := range nodes {
		uses := nodes[i].Uses[:0]
		for _, u := range nodes[i].Uses {
			if kept[u] && u != nodes[i].ID {
				uses = append(uses, u)
			}
		}
		nodes[i].Uses = uses
	}
	out, err := json.Marshal(nodes)
	if err != nil {
		return ""
	}
	return string(out)
}

// cleaveFileInfo holds per-file metadata extracted from a cleave result.
type cleaveFileInfo struct {
	Formula         string
	Elements        string
	FileType        string
	TopTraits       string // JSON []TopTrait, "" when none; see TopTrait
	TraitGraph      string // JSON []TraitNode, "" when none; see TraitNode
	Score           int
	MaxCrit         int
	SuspiciousCount int
}

// CleaveParseResult holds all metadata extracted from a single JSON parse
// of a cleave result, combining file info and canonical SHA computation.
type CleaveParseResult struct {
	CanonicalSHA  string
	RootSHA       string // depth-zero digest reported by cleave, when present and valid
	TraitsVersion string // "tv" field from compact report (first 5 chars of traits commit)
	FileInfo      cleaveFileInfo
}

type cleaveTraitEntry struct {
	ID    string          `json:"id"`
	OldID string          `json:"i"`
	Dep   json.RawMessage `json:"dep"`
	// Uses names the traits a composite rule required, as indices into this
	// file's own trait array. Carried so the trait graph can record the
	// relation by id; empty for an atomic trait.
	Uses     []int   `json:"uses"`
	Conf     float64 `json:"conf"`
	OldConf  float64 `json:"c"`
	Level    int     `json:"crit"`
	OldLevel int     `json:"l"`
}

type cleaveCompactFileEntry struct {
	Formula    string             `json:"mol"`
	OldFormula string             `json:"f"`
	SHA256     string             `json:"sha"`
	FileType   string             `json:"type"`
	Traits     []cleaveTraitEntry `json:"traits"` // v8
	V7Traits   []cleaveTraitEntry `json:"find"`   // v7
	OldTraits  []cleaveTraitEntry `json:"ts"`     // v4
	Score      int                `json:"risk"`
	OldScore   int                `json:"x"`
	Depth      int                `json:"depth"` // v8
	OldDepth   int                `json:"dp"`    // v7
}

// ParseCleaveResult extracts file info and canonical SHA from a cleave compact
// result in a single JSON parse. It intentionally reads only stable files[]
// metadata, accepting old fs[] keys for cached rows.
func ParseCleaveResult(sha256 string, result []byte) CleaveParseResult {
	if len(result) == 0 {
		return CleaveParseResult{CanonicalSHA: sha256}
	}
	var report struct {
		TraitsVersion    string                   `json:"rev"` // v8
		OldTraitsVersion string                   `json:"tv"`  // v7
		Files            []cleaveCompactFileEntry `json:"files"`
		OldFiles         []cleaveCompactFileEntry `json:"fs"`
	}
	if json.Unmarshal(result, &report) != nil {
		return CleaveParseResult{CanonicalSHA: sha256}
	}
	if len(report.Files) == 0 || !parsedCleaveFilesLookCompact(report.Files) {
		report.Files = report.OldFiles
	}

	// Canonical SHA: lexicographic minimum across sample and all embedded files.
	canonical := sha256
	rootSHA := ""
	for i := range report.Files {
		f := &report.Files[i]
		if len(f.SHA256) == 64 && f.SHA256 < canonical {
			canonical = f.SHA256
		}
		depth := f.Depth
		if depth == 0 {
			depth = f.OldDepth
		}
		candidate := strings.ToLower(f.SHA256)
		if rootSHA == "" && depth == 0 && isLowerHexSHA256(candidate) {
			rootSHA = candidate
		}
	}

	// File info for the matching entry.
	var fi cleaveFileInfo
	for i := range report.Files {
		f := &report.Files[i]
		if f.SHA256 != "" && !strings.EqualFold(f.SHA256, sha256) {
			continue
		}
		formula := f.Formula
		if formula == "" {
			formula = f.OldFormula
		}
		score := f.Score
		if score == 0 {
			score = f.OldScore
		}
		traits := f.Traits
		if len(traits) == 0 {
			traits = f.V7Traits
		}
		if len(traits) == 0 {
			traits = f.OldTraits
		}
		maxCrit := 0
		suspicious := 0
		var top []TopTrait
		for _, t := range traits {
			level := t.Level
			if level == 0 {
				level = t.OldLevel
			}
			if level > maxCrit {
				maxCrit = level
			}
			id := firstNonEmptyStr(t.ID, t.OldID)
			if level >= 4 {
				suspicious++
				if id != "" {
					top = append(top, TopTrait{ID: id, Crit: level, Dep: t.Dep})
				}
			}
		}
		graph := traitGraphNodes(traits)
		fi = cleaveFileInfo{
			Formula:         formula,
			Elements:        stripSubscripts(formula),
			FileType:        f.FileType,
			TopTraits:       encodeTopTraits(top),
			TraitGraph:      encodeTraitGraph(graph),
			Score:           score,
			MaxCrit:         maxCrit,
			SuspiciousCount: suspicious,
		}
		break
	}

	tv := report.TraitsVersion
	if tv == "" {
		tv = report.OldTraitsVersion
	}
	return CleaveParseResult{CanonicalSHA: canonical, RootSHA: rootSHA, FileInfo: fi, TraitsVersion: tv}
}

func parsedCleaveFilesLookCompact(files []cleaveCompactFileEntry) bool {
	for i := range files {
		f := &files[i]
		if f.SHA256 != "" || f.FileType != "" || f.Depth != 0 || f.OldDepth != 0 || f.Formula != "" || f.OldFormula != "" {
			return true
		}
	}
	return false
}

// parseCleaveFile extracts file info only (for callers that don't need canonical SHA).
func parseCleaveFile(sha256 string, result []byte) cleaveFileInfo {
	return ParseCleaveResult(sha256, result).FileInfo
}

// encodeTopTraits renders the top_traits column value: the highest-criticality
// entries (stable order within a level, mirroring the finding order cleave
// emitted), capped at topTraitLimit, as compact JSON — "" when none qualify.
func encodeTopTraits(top []TopTrait) string {
	if len(top) == 0 {
		return ""
	}
	slices.SortStableFunc(top, func(a, b TopTrait) int { return b.Crit - a.Crit })
	if len(top) > topTraitLimit {
		top = top[:topTraitLimit]
	}
	out, err := json.Marshal(top)
	if err != nil {
		return ""
	}
	return string(out)
}

// firstNonEmptyStr returns the first non-empty string.
func firstNonEmptyStr(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// stripSubscripts removes Unicode subscript digits (₀-₉) from a formula,
// producing the qualitative element list.
func stripSubscripts(formula string) string {
	var b strings.Builder
	for _, r := range formula {
		if r < '₀' || r > '₉' {
			_, _ = b.WriteRune(r)
		}
	}
	return b.String()
}

// canonicalSHA returns the lexicographic minimum SHA256 across the sample
// itself and all embedded files in the cleave result. Used by collimator for
// deterministic train/test split assignment — archives sharing an inner file
// get the same canonical SHA and land in the same partition.
func canonicalSHA(sha256 string, cleaveResult []byte) string {
	canonical := sha256
	if len(cleaveResult) == 0 {
		return canonical
	}
	var report struct {
		Files []struct {
			SHA256 string `json:"sha"`
		} `json:"files"`
		OldFiles []struct {
			SHA256 string `json:"sha"`
		} `json:"fs"`
	}
	if json.Unmarshal(cleaveResult, &report) != nil {
		return canonical
	}
	if len(report.Files) == 0 {
		report.Files = report.OldFiles
	}
	for _, f := range report.Files {
		if len(f.SHA256) == 64 && f.SHA256 < canonical {
			canonical = f.SHA256
		}
	}
	return canonical
}

// ExplodeArchiveMembers parses the cleave_result of the given sample and
// inserts one row per embedded file (depth > 0). Each member inherits the
// parent's label, label_source, source, feed, and canonical_sha256. Members get
// a single-file cleave_result and a litmus_result for just their file entry.
//
// For bad archives, members without hostile risk or >1 suspicious finding
// are marked skip="skip-benign-archive-item". Duplicate SHA256s are silently skipped.
// Returns the number of new rows inserted.
// memberSamplesFromEnvelope builds the per-member sample rows embedded in an
// archive's full cleave envelope (parent.CleaveResult). Each member inherits the
// parent's label/source/feed/ecosystem/canonical and receives a single-file
// cleave result, its litmus slice, and a per-archive path. It is pure (no DB
// access) so the same members can be persisted inside the parent's store
// transaction by StoreResult, or via ExplodeArchiveMembers. parent.AnalyzedAt
// stamps each member's analyzed_at, which gates the freshness refresh on store.
func memberSamplesFromEnvelope(parent *Sample) []*Sample {
	e := newMemberEnvelope(parent)
	if e == nil {
		return nil
	}
	return e.buildRange(0, e.len())
}

// memberTrait reads a member's per-trait criticality across envelope
// generations: v8 uses crit/conf, pre-v8 used l/c.
type memberTrait struct {
	Crit    int     `json:"crit"`
	OldCrit int     `json:"l"`
	Conf    float64 `json:"conf"`
	OldConf float64 `json:"c"`
}

// memberEnvelope holds an archive's parsed cleave envelope so its members can be
// built in bounded batches rather than all at once: a large archive otherwise
// materializes every member's re-marshaled cleave slice simultaneously, several
// times the envelope size, held across the whole store. The parent litmus
// envelope is parsed once (into litmus), so per-member extraction is O(1) rather
// than the former O(N²) re-parse for every member.
type memberEnvelope struct {
	parent        *Sample
	litmus        *litmusMemberIndex
	traitsVersion string
	version       json.RawMessage // the envelope's "v", carried onto each member verbatim
	factProfile   string          // the envelope's "fp", carried onto each member
	files         []json.RawMessage
}

// newMemberEnvelope parses parent.CleaveResult into its member entries, applying
// the generation fallback (files/fs) and the fan-out cap. A nil result means the
// parent carries no usable envelope, hence no members.
func newMemberEnvelope(parent *Sample) *memberEnvelope {
	if len(parent.CleaveResult) == 0 {
		return nil
	}

	var report struct {
		Version          json.RawMessage   `json:"v"`
		FactProfile      string            `json:"fp"`
		TraitsVersion    string            `json:"rev"`
		OldTraitsVersion string            `json:"tv"`
		Files            []json.RawMessage `json:"files"`
		OldFiles         []json.RawMessage `json:"fs"`
	}
	if err := json.Unmarshal(parent.CleaveResult, &report); err != nil {
		slog.Warn("parse cleave result for member extraction", "parent", parent.SHA256, "error", err)
		return nil
	}
	files := report.Files
	if len(files) == 0 {
		files = report.OldFiles
	}

	// Carry the traits version onto the members. This is load-bearing, not
	// bookkeeping: /v1/intake/held reports a verdict "current" only when the stored
	// samples.traits_version matches the producer's, and scan skips re-posting
	// exactly those. Exploded members used to inherit no version, so they were
	// never current, so every archive containing a popular dependency re-posted
	// its verdict — which is the write this whole path is most expensive for
	// (see memberConflictUpdatePG). Worse, it was self-perpetuating: a
	// standalone row analyzed WITH a version had its cleave_result overwritten
	// by a rev-less member envelope the next time any archive containing it was
	// analyzed, destroying the very signal that would have stopped the fan-out.
	//
	// Prefer the version the caller resolved (StoreResult's argument, which has
	// the report -> server litmus -> worker-reported fallback chain behind it)
	// and fall back to whatever the envelope itself declares.
	traitsVersion := parent.TraitsVersion
	if traitsVersion == "" {
		traitsVersion = report.TraitsVersion
	}
	if traitsVersion == "" {
		traitsVersion = report.OldTraitsVersion
	}

	// Bound the fan-out. A cleave result is worker-supplied and capped only by
	// the API body size (256 MiB), so a crafted or pathological `fs` array of
	// millions of tiny entries would otherwise materialize millions of *Sample,
	// a parallel [][]any in the batch insert, and millions of DB rows from a
	// single request — an OOM / DB-pollution lever. The cap is far above any
	// real archive's analyzed member count; truncation is logged so a genuine
	// archive that ever approaches it is visible rather than silently clipped.
	if len(files) > maxArchiveMembers {
		slog.Warn("archive explosion truncated: member count exceeds cap",
			"parent", parent.SHA256, "reported", len(files), "cap", maxArchiveMembers)
		files = files[:maxArchiveMembers]
	}
	return &memberEnvelope{
		parent:        parent,
		files:         files,
		litmus:        newLitmusMemberIndex(parent.LitmusResult),
		traitsVersion: traitsVersion,
		version:       report.Version,
		factProfile:   report.FactProfile,
	}
}

// len reports the number of member entries before per-entry skips.
func (e *memberEnvelope) len() int {
	if e == nil {
		return 0
	}
	return len(e.files)
}

// buildRange builds the member samples for entries [start,end). The heavy
// per-member cleave and litmus slices are allocated here, so a caller storing in
// batches can build, persist, and release one batch at a time instead of holding
// every member at once. Entries cleave couldn't classify (no depth, bad sha, no
// type or path) are skipped, so the result may be shorter than end-start.
func (e *memberEnvelope) buildRange(start, end int) []*Sample {
	members := make([]*Sample, 0, end-start)
	for id := start; id < end; id++ {
		raw := e.files[id]
		// The members-array key was renamed across envelope generations
		// (v8 "traits", v7 "find", v4 "ts"), as were depth ("depth"/"dp") and
		// size ("size"/"sz"). Decode every generation so old envelopes still
		// explode; the cascade below prefers the newest present.
		var entry struct {
			SHA256   string `json:"sha"`
			FileType string `json:"type"`
			Path     string `json:"path"`
			// Rel is cleave's edge type to the parent: absent for an
			// ordinary contained member, "fetched" for content retrieved
			// from a reference the parent declares (never inside it),
			// "unpacked"/"registry" for transform/sidecar nodes. Carried
			// into sample_locations.rel so consumers can tell "found in
			// this archive" from "referenced by this sample".
			Rel      string        `json:"rel"`
			V8Traits []memberTrait `json:"traits"`
			V7Traits []memberTrait `json:"find"`
			V4Traits []memberTrait `json:"ts"`
			Size     int64         `json:"size"`  // v8 + v7
			V4Size   int64         `json:"sz"`    // v4
			Depth    int           `json:"depth"` // v8
			V4Depth  int           `json:"dp"`    // v4–v7
		}
		if json.Unmarshal(raw, &entry) != nil {
			continue
		}
		depth := entry.Depth
		if depth == 0 {
			depth = entry.V4Depth
		}
		if depth == 0 {
			continue // depth 0 is the container itself, not a member
		}
		traits := entry.V8Traits
		if len(traits) == 0 {
			traits = entry.V7Traits
		}
		if len(traits) == 0 {
			traits = entry.V4Traits
		}
		if entry.Size == 0 {
			entry.Size = entry.V4Size
		}
		// Cleave's hex output is conventionally lowercase, but normalize
		// here so one upstream quirk can't bifurcate the dataset.
		entry.SHA256 = strings.ToLower(entry.SHA256)
		if !isLowerHexSHA256(entry.SHA256) {
			continue
		}

		// Trivially small members are dropped for the same reason such files are
		// never ingested from disk: too few bytes to classify. Checked here
		// because member rows reach Postgres through sampleStagingRows, which
		// bypasses validSample.
		if entry.SHA256 == emptySHA256 || (entry.Size > 0 && entry.Size < MinSampleSize) {
			continue
		}

		// Skip members cleave couldn't classify: they have no analytical value
		// and inserting them just pollutes the DB with rows the pipeline will
		// never usefully act on.
		if entry.FileType == "" {
			continue
		}

		// Members without an in-archive path can't be given a meaningful
		// location, so drop them rather than inserting rows with empty path.
		if entry.Path == "" {
			continue
		}

		// Count suspicious+ findings with sufficient confidence for skip logic.
		maxLevel := 0
		suspiciousCount := 0
		for _, t := range traits {
			level := t.Crit
			if level == 0 {
				level = t.OldCrit
			}
			if level > maxLevel {
				maxLevel = level
			}
			if level >= 4 { // suspicious+
				suspiciousCount++
			}
		}

		// A member's label and skip are inherited from the archive: shipping
		// inside a bad package is evidence about the member, and an unremarkable
		// member of one is not worth queueing on its own. Neither argument
		// survives a reference edge. A package naming a dependency says nothing
		// about that dependency's contents — the dependency has its own author,
		// its own registry entry, and its own verdict, and inheriting "bad" here
		// is how a benign library ends up labelled hostile because something
		// hostile depended on it. A referenced artifact stays unlabelled until it
		// is judged on its own bytes — which means labelUnknown, the no-claims
		// pool the triage queues select, and NOT "". An empty label is invisible
		// to every selector (they match 'bad'/'good'/'unknown'/'sighted'
		// exactly), so writing "" here is what would keep the dependency from
		// ever being judged at all. It is also unrecoverable: labelRank scores
		// "" and 'unknown' both 0, and the upsert only promotes on a strictly
		// greater rank, so a later insert carrying 'unknown' cannot heal it.
		containment := Rel(entry.Rel).IsContainment()
		label, labelSource := labelUnknown, ""
		skip := ""
		if containment {
			label, labelSource = e.parent.Label, e.parent.LabelSource
			if e.parent.Label == "bad" && maxLevel < 5 && suspiciousCount <= 1 {
				skip = skipBenignArchiveItem
			}
		}

		// Re-emit the parent's envelope metadata so a member's stored envelope
		// is self-describing: ParseCleaveResult reads "rev" back out of it, so a
		// member that is later re-stored keeps its version instead of silently
		// reverting to none. "v" is the schema generation the claims sweeps
		// select on, and "fp" names the fact profile the member's facts were
		// reduced to: without it a reduced member reads as full facts and model
		// training silently zeroes the inputs it lacks. Each is omitted when
		// unknown rather than written empty, as CompactReport does.
		singleFile, err := json.Marshal(struct {
			Version       json.RawMessage   `json:"v,omitempty"`
			FactProfile   string            `json:"fp,omitempty"`
			TraitsVersion string            `json:"rev,omitempty"`
			Files         []json.RawMessage `json:"files"`
		}{Version: e.version, FactProfile: e.factProfile, TraitsVersion: e.traitsVersion, Files: []json.RawMessage{raw}})
		if err != nil {
			continue
		}

		// Cleave emits entry.Path with "!!" as the archive-boundary
		// delimiter. We adopt the same delimiter end-to-end so stored
		// paths preserve cleave's format; the only transformation is
		// replacing cleave's absolute archive prefix with our own
		// relativized parent.Path. Shape:
		//   cleave dp=1  "/abs/foo.tgz!!pkg/index.js"
		//   stored       "bad/foo.tgz!!pkg/index.js"
		// For dp>=2 cleave's prefix is already relative and may contain
		// extra "!"/"!!" layers; we still substitute parent.Path on the
		// left so the outer archive is identified unambiguously.
		// An anonymous leaf of the root itself ("/abs/drop.elf##elf@0xb0a0")
		// has no archive boundary: it is named by its own step, joined to the
		// parent as cleave joins it, and never by cleave's local path.
		inArchive, boundary := entry.Path, "!!"
		if idx := strings.LastIndex(inArchive, "!!"); idx >= 0 {
			inArchive = inArchive[idx+2:]
		} else if idx := strings.Index(inArchive, "##"); idx >= 0 {
			inArchive, boundary = inArchive[idx:], ""
		}
		memberPath := inArchive
		if e.parent.Path != "" {
			memberPath = e.parent.Path + boundary + inArchive
		}

		firstAnalyzedAt := e.parent.FirstAnalyzedAt
		if firstAnalyzedAt == nil {
			firstAnalyzedAt = e.parent.AnalyzedAt
		}
		members = append(members, &Sample{
			SHA256:          entry.SHA256,
			Source:          SourceExploded, // hopper extracted this row; parent lineage is in Parent
			Feed:            e.parent.Feed,
			Ecosystem:       e.parent.Ecosystem,
			Filename:        inArchive,
			FileType:        entry.FileType,
			SizeBytes:       entry.Size,
			Label:           label,
			LabelSource:     labelSource,
			Path:            memberPath,
			CleaveResult:    singleFile,
			LitmusResult:    e.litmus.forMember(id),
			CanonicalSHA256: e.parent.CanonicalSHA256,
			Parent:          e.parent.SHA256,
			LocationRel:     entry.Rel,
			Skip:            skip,
			AnalyzedAt:      e.parent.AnalyzedAt,
			FirstAnalyzedAt: firstAnalyzedAt,
			TraitsVersion:   e.traitsVersion,
		})
	}

	return members
}

// ExplodeArchiveMembers persists an archive's members out-of-band. StoreResult
// now does this atomically with the parent write, so this remains only for
// callers that re-derive members from an already-stored parent (and tests). It
// inserts new members and refreshes any whose stored analysis this archive's
// supersedes. Returns the number of new rows inserted.
func (db *DB) ExplodeArchiveMembers(ctx context.Context, parent *Sample) (int64, error) {
	members := memberSamplesFromEnvelope(parent)
	if len(members) == 0 {
		return 0, nil
	}
	n, _, err := db.InsertSampleBatch(ctx, members)
	if err != nil {
		return n, err
	}
	if _, rerr := db.RefreshStaleMemberAnalysis(ctx, members); rerr != nil {
		slog.Warn("refresh stale member analysis failed", "parent", parent.SHA256, "error", rerr)
	}
	return n, nil
}

// RefreshStaleMemberAnalysis updates existing sample rows whose stored analysis
// predates the supplied members', so a newer archive's richer per-member
// analysis supersedes a stale standalone (or earlier-archive) result that
// InsertSampleBatch's ON CONFLICT leaves frozen. Only cleave_result,
// litmus_result, and analyzed_at move, and only strictly forward in time;
// label/path/skip are never touched (that stays the walker clause's job).
// Members carrying no analysis or no analysis date are skipped, so a refresh can
// never blank an existing result. Returns the number of rows refreshed.
func (db *DB) RefreshStaleMemberAnalysis(ctx context.Context, members []*Sample) (int64, error) {
	rows := make([]staleRefresh, 0, len(members))
	for _, m := range members {
		if m == nil || m.SHA256 == "" || len(m.CleaveResult) == 0 || m.AnalyzedAt == nil {
			continue
		}
		// Only a containment member's analysis is a refinement of the archive's
		// own. What this pushes is a single-file slice of the parent's report,
		// which for a contained member is the whole story. A referenced artifact
		// has its own standalone report — for a dependency that is itself an
		// archive, an entire member tree — and overwriting it with a one-node
		// stub would erase that analysis and re-derive max_crit and
		// suspicious_count from the stub, dropping the dependency out of the
		// triage queues that select on them.
		if !Rel(m.LocationRel).IsContainment() {
			continue
		}
		rows = append(rows, staleRefresh{
			SHA256:       m.SHA256,
			CleaveResult: m.CleaveResult,
			LitmusResult: m.LitmusResult,
			AnalyzedAt:   *m.AnalyzedAt,
		})
	}
	if len(rows) == 0 {
		return 0, nil
	}
	if db.pool != nil {
		n, err := db.refreshStaleMemberAnalysisPG(ctx, rows)
		if err == nil {
			db.forgetSamples(members)
		}
		return n, err
	}
	n, err := db.refreshStaleMemberAnalysisSQLite(ctx, rows)
	if err == nil {
		db.forgetSamples(members)
	}
	return n, err
}

// staleRefresh is one row's freshness-gated analysis refresh: the content to
// write and the analysis time that must beat the stored row's to win.
type staleRefresh struct {
	AnalyzedAt   time.Time
	SHA256       string
	CleaveResult []byte
	LitmusResult []byte
}

// litmusMemberIndex holds a parent litmus envelope parsed once so each member's
// slice can be extracted in O(1). Re-parsing the whole envelope per member (the
// former behavior) is O(N²) over an archive's members — a transient-allocation
// firehose for large archives. A nil *litmusMemberIndex is valid and yields nil
// for every member.
type litmusMemberIndex struct {
	meta    map[string]json.RawMessage // envelope-level metadata applied to every member
	byID    map[int]map[string]json.RawMessage
	byIndex []map[string]json.RawMessage
}

// newLitmusMemberIndex parses a parent litmus envelope into its per-member
// entries. An empty or unparseable envelope yields nil (a valid, all-nil index).
func newLitmusMemberIndex(parent []byte) *litmusMemberIndex {
	if len(parent) == 0 {
		return nil
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(parent, &envelope); err != nil {
		return nil
	}
	rawFiles := envelope["files"]
	if len(rawFiles) == 0 {
		rawFiles = envelope["fs"]
	}
	var files []map[string]json.RawMessage
	if err := json.Unmarshal(rawFiles, &files); err != nil {
		return nil
	}
	idx := &litmusMemberIndex{meta: envelope, byIndex: files}
	for _, f := range files {
		var got int
		if err := json.Unmarshal(f["id"], &got); err != nil {
			continue
		}
		if idx.byID == nil {
			idx.byID = make(map[int]map[string]json.RawMessage, len(files))
		}
		if _, exists := idx.byID[got]; !exists {
			idx.byID[got] = f // first entry wins, matching the former linear scan
		}
	}
	return idx
}

// forMember returns the litmus slice for the member at id, preferring an entry
// whose "id" field matches and falling back to the positional entry. Returns nil
// when there is no such member or it carries no findings.
func (idx *litmusMemberIndex) forMember(id int) []byte {
	if idx == nil {
		return nil
	}
	member := idx.byID[id]
	if member == nil && id >= 0 && id < len(idx.byIndex) {
		member = idx.byIndex[id]
	}
	if member == nil || len(member["prob"]) == 0 {
		return nil
	}

	out := make(map[string]json.RawMessage, len(member)+4)
	// Pass through envelope-level metadata that applies to every member.
	// `lvl` is the per-100M severity level. For older
	// litmus outputs we also carry `level`/`threshold`/`thresholds` so
	// already-stored results stay readable; these are no-ops on v2 envelopes.
	for _, key := range []string{"v", "version", "thresholds", "threshold", "level", "lvl", "l", "conf", "analyzed_at"} {
		if v := idx.meta[key]; len(v) != 0 {
			out[key] = v
		}
	}
	maps.Copy(out, member)
	b, err := json.Marshal(out)
	if err != nil {
		return nil
	}
	return b
}

// MaxMemberLitmusClass returns the highest [LitmusClass] across an envelope's
// per-member entries, falling back to the envelope's own class when it carries
// no member array.
//
// This is the question TriageHighest's population actually asks. That selector
// keys on a hot MEMBER's litmus_class but returns the member's ROOT ARCHIVE, so
// a consumer holding a fresh scan of the archive cannot answer "does this still
// belong in the queue" from the envelope-level class alone -- the archive
// aggregate is not the member's class. Taking the max over members restores the
// predicate: the archive qualifies while any member still scores hostile.
//
// Each member is resolved through the same merge forMember performs, so a member
// carrying no class of its own inherits the envelope's level exactly as it would
// when stored -- keeping this in lockstep with what the DB column would hold.
func MaxMemberLitmusClass(envelope []byte) int {
	idx := newLitmusMemberIndex(envelope)
	if idx == nil {
		return LitmusClass(envelope)
	}
	// best starts at ClassUnknown so an envelope whose members are all unstated
	// reports that, rather than reporting the benign it never established.
	seen := false
	best := ClassUnknown
	consider := func(slice []byte) {
		if len(slice) == 0 {
			return
		}
		seen = true
		if c := LitmusClass(slice); c > best {
			best = c
		}
	}
	for i := range idx.byIndex {
		consider(idx.forMember(i))
	}
	for id := range idx.byID {
		consider(idx.forMember(id))
	}
	if !seen {
		return LitmusClass(envelope)
	}
	return best
}

// litmusResultForMember extracts a single member's litmus slice. It is a
// single-shot wrapper over litmusMemberIndex; callers exploding many members
// should build the index once (memberEnvelope does) to amortize the parse.
func litmusResultForMember(parent []byte, id int) []byte {
	return newLitmusMemberIndex(parent).forMember(id)
}

func cleaveFileIndexForSHA(result []byte, sha256 string) (int, bool) {
	var report struct {
		Files []struct {
			SHA256 string `json:"sha"`
		} `json:"files"`
		OldFiles []struct {
			SHA256 string `json:"sha"`
		} `json:"fs"`
	}
	if json.Unmarshal(result, &report) != nil {
		return 0, false
	}
	if len(report.Files) == 0 {
		report.Files = report.OldFiles
	}
	for i, f := range report.Files {
		if strings.EqualFold(f.SHA256, sha256) {
			return i, true
		}
	}
	return 0, false
}

// SetSkip sets the training-exclusion reason on a sample.
// Pass "" to clear.
func (db *DB) SetSkip(ctx context.Context, sha256, skip string) error {
	if db.pool != nil {
		return db.writeSHA(sha256, db.setSkipPG(ctx, sha256, skip))
	}
	return db.writeSHA(sha256, db.setSkipSQLite(ctx, sha256, skip))
}

// MaxClaimAttempts is the number of times a pending sample may be handed to a
// worker without producing a result before ReapStuck skips it as poison. The
// Tier-1 claim queries also stop offering a sample once it reaches this count,
// so a wedging sample can't keep burning worker capacity while it waits to be
// reaped.
const MaxClaimAttempts = 8

// Unexported alias so the claim queries in pg.go / sqlite.go can reference the
// threshold without the package qualifier.
const maxClaimAttempts = MaxClaimAttempts

// IncrementAttempts bumps the claim-attempt counter for the given samples. It
// does not touch updated_at — a claim is not progress. Called from /v1/work/next
// with the batch a worker just claimed.
//
// It deliberately does not invalidate the lookup cache. attempts is claim
// bookkeeping and no lookup response carries it — Sample has no such field —
// so there is nothing cached that a bump can make stale. This is how
// MarkClaimHandout already treats claimed_first_at; invalidating here was the
// outlier, and an expensive one: forgetSHAs takes the pool's writer lock once
// per sha to drop its key, and for any sha that was not itself cached — the
// common case, since most claims are of unanalyzed samples — then scans the
// whole pool for purl keys to match. That ran on every /v1/work/next, the hottest
// path in the server, against a reader-biased lock whose writers must drain
// every reader slot. The resulting convoy, not the database, is what stalled
// /v1/lookup fleet-wide on 2026-09-22.
func (db *DB) IncrementAttempts(ctx context.Context, shas []string) error {
	if db.pool != nil {
		return db.incrementAttemptsPG(ctx, shas)
	}
	return db.incrementAttemptsSQLite(ctx, shas)
}

// ShasWithProvenance returns the subset of shas whose sample row carries a
// provenance sidecar (a non-null provenance column), as a set for O(1) lookup.
// Used by the claim path to stamp ClaimJob.HasProvenance so a worker fetches a
// sample's registry record only when one exists. A sample with provenance but no
// registry slot is a tolerated false positive — the worker simply finds no
// record — so this stays one cheap presence check rather than a JSONB path probe
// whose syntax differs across backends.
func (db *DB) ShasWithProvenance(ctx context.Context, shas []string) (map[string]bool, error) {
	if len(shas) == 0 {
		return map[string]bool{}, nil
	}
	if db.pool != nil {
		return db.shasWithProvenancePG(ctx, shas)
	}
	return db.shasWithProvenanceSQLite(ctx, shas)
}

// ReapStuck marks pending samples claimed MaxClaimAttempts or more times
// without a result as skip='stuck', removing them from the pending pool.
// Returns the number reaped.
func (db *DB) ReapStuck(ctx context.Context) (int64, error) {
	var n int64
	var err error
	if db.pool != nil {
		n, err = db.reapStuckPG(ctx, maxClaimAttempts)
	} else {
		n, err = db.reapStuckSQLite(ctx, maxClaimAttempts)
	}
	if err == nil && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// MaxJobBytes is the largest sample any scan worker will analyze (workers
// advertise the same value as max_bytes on /v1/work/next and reject anything
// larger). Kept in sync with MAX_JOB_BYTES in scan's worker.
const MaxJobBytes = 16 * 1024 * 1024 * 1024

// ReapOversized marks pending samples larger than MaxJobBytes as
// skip='oversized'. Every worker filters its claims to max_bytes ≤ MaxJobBytes,
// so such samples would otherwise sit in the pending pool forever without ever
// being handed out. Returns the number reaped.
func (db *DB) ReapOversized(ctx context.Context) (int64, error) {
	var n int64
	var err error
	if db.pool != nil {
		n, err = db.reapOversizedPG(ctx, MaxJobBytes)
	} else {
		n, err = db.reapOversizedSQLite(ctx, MaxJobBytes)
	}
	if err == nil && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// SampleLocationKey identifies one (sha256, path) standalone file.
type SampleLocationKey struct {
	SHA256 string
	Path   string
}

// StartWalkStaging empties walk_staging at the start of a full walk. The walk
// then streams every standalone file it sees into the table via StageLocations,
// and ReconcilePools anti-joins it against samples to find moved/missing files.
func (db *DB) StartWalkStaging(ctx context.Context) error {
	if db.pool != nil {
		return db.startWalkStagingPG(ctx)
	}
	return db.startWalkStagingSQLite(ctx)
}

// StageLocations records (sha256, path) standalone files seen in the current
// walk into walk_staging. Cheap append-only inserts (PG: UNLOGGED, no WAL),
// replacing the per-file last_seen_at UPDATE that previously cost millions of
// indexed writes per walk.
func (db *DB) StageLocations(ctx context.Context, keys []SampleLocationKey) error {
	if len(keys) == 0 {
		return nil
	}
	if db.pool != nil {
		return db.stageLocationsPG(ctx, keys)
	}
	return db.stageLocationsSQLite(ctx, keys)
}

// DeleteSample removes a single sample by SHA256. Returns nil even if no
// row matched (idempotent, like a DELETE with a WHERE clause).
func (db *DB) DeleteSample(ctx context.Context, sha256 string) error {
	var err error
	if db.pool != nil {
		err = db.deleteSamplePG(ctx, sha256)
	} else {
		err = db.deleteSampleSQLite(ctx, sha256)
	}
	return db.writeSHA(sha256, err)
}

// PurgeUnsupported deletes all samples that were analyzed but for which
// cleave produced no recognized file type — rows that slipped past
// ingest-time classification and carry no analytical value. Returns the
// number of rows deleted. When dryRun is true, the query runs as a
// SELECT count(*) and no rows are removed.
//
// Uses the idx_samples_file_type index, so it's cheap even on large tables.
func (db *DB) PurgeUnsupported(ctx context.Context, dryRun bool) (int64, error) {
	var n int64
	var err error
	if db.pool != nil {
		n, err = db.purgeUnsupportedPG(ctx, dryRun)
	} else {
		n, err = db.purgeUnsupportedSQLite(ctx, dryRun)
	}
	if err == nil && !dryRun && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// cleanupBatchPause is the delay between chunks of a batched cleanup delete
// (CleanupStage.BatchSize > 0). Short enough that a multi-million-row stage
// still finishes in a reasonable time, long enough to leave room for
// concurrent traffic and a logical replica between chunks.
const cleanupBatchPause = 200 * time.Millisecond

// CleanupStage identifies a category of dead-end samples — records whose
// skip marker means they can never be re-analyzed (missing on disk, lost
// path, corrupt, encrypted) or have been superseded. Predicates are
// compile-time constants; callers select a stage by name, so no caller
// input is ever interpolated into SQL.
type CleanupStage struct {
	Name        string
	Description string
	predicate   string // SQL fragment applied to the samples table
	// BatchSize, when nonzero, deletes this stage in chunks of this many
	// rows (ordered by id, each chunk its own transaction, paused between)
	// instead of one transaction for the whole stage. Every other stage here
	// is small enough that a single transaction is no burden; a stage that
	// can reach millions of rows needs batching so the delete doesn't hold
	// one long-lived lock or throw off a burst of WAL a logical replica has
	// to catch up through.
	BatchSize int
}

// CleanupStages lists cleanup categories from largest/most-confidently-dead
// to smallest/edge-case. Keep the order stable: the CLI walks it in this
// order and users may rely on it when scripting with --stage.
var CleanupStages = []CleanupStage{
	{
		Name: "registry_metadata_only",
		Description: "root-purl registry-metadata fallbacks scan mistakenly content-addressed " +
			"by a non-reproducible hash",
		// scan's root-purl registry-metadata fallback (real artifact bytes
		// unfetchable — a removed version, or a fetch failure) mistakenly
		// content-addressed the registry's own JSON record: the record embeds
		// call-time-relative fields (age_days, releases_24h, …), so it hashes
		// differently on every single fetch of the same coordinate and never
		// deduplicates. Fixed in scan's classify_purl on 2026-08-27 (it now
		// redirects onto real content when hopper already holds it, or posts
		// nothing at all when it doesn't) — these are the rows the bug
		// already minted before the fix landed. `path = ''` because bytes
		// never move for this filename pattern; safe alongside `filename
		// LIKE` since a real artifact is never named this way
		// (registry_doc_name() in scan's fetch.rs always appends the literal
		// suffix). Measured 2026-08-27 against production: 6,197,578 rows —
		// this bug had been running for roughly a week, not just that
		// session. Batched: a single-transaction delete at this size would
		// hold a long lock and burst enough WAL to visibly lag the
		// hopper_replica_galadriel logical replication slot.
		predicate: "path = '' AND filename LIKE '%.registry.json'",
		BatchSize: 50_000,
	},
	{Name: "empty_path", Description: "samples whose original path was lost", predicate: "skip = 'empty_path'"},
	{Name: "missing", Description: "files marked missing from disk", predicate: "skip = 'missing'"},
	{Name: "corrupt", Description: "files too damaged to analyze", predicate: "skip = 'corrupt'"},
	{Name: "encrypted", Description: "encrypted files that will never be analyzable", predicate: "skip = 'encrypted'"},
	{Name: "replaced", Description: "samples superseded by a newer version", predicate: "skip = 'replaced'"},
	{
		Name: "dataset_metadata",
		Description: "registry documents (meta.json.zst, metadata.json, maintainers.json) a walk ingested " +
			"as samples from a dataset tree before it learned they are provenance, plus their members",
		predicate: datasetMetadataStagePredicate(),
	},
}

// CleanupStageByName returns the stage with the given short name.
func CleanupStageByName(name string) (CleanupStage, bool) {
	for _, s := range CleanupStages {
		if s.Name == name {
			return s, true
		}
	}
	return CleanupStage{}, false
}

// CountCleanup returns how many rows a cleanup stage would delete.
func (db *DB) CountCleanup(ctx context.Context, stage CleanupStage) (int64, error) {
	if db.pool != nil {
		return db.countCleanupPG(ctx, stage)
	}
	return db.countCleanupSQLite(ctx, stage)
}

// ApplyCleanup deletes the rows matched by stage (plus their reports) in
// a single transaction. Returns the number of sample rows removed.
func (db *DB) ApplyCleanup(ctx context.Context, stage CleanupStage) (int64, error) {
	var n int64
	var err error
	if db.pool != nil {
		n, err = db.applyCleanupPG(ctx, stage)
	} else {
		n, err = db.applyCleanupSQLite(ctx, stage)
	}
	if err == nil && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// AppName identifies the connecting service to PostgreSQL. It lands in
// application_name, which is what pg_stat_activity, pg_stat_statements and
// log_line_prefix attribute a backend by.
//
// It is a distinct type rather than a plain string so the DSN cannot be passed
// in its place: an untyped constant ("prism") converts implicitly and reads
// naturally, while a string variable holding a DSN does not compile.
//
// Why Open requires it instead of defaulting: every service on this fleet —
// hopper, prism, promoter, forager, cyclotron, gauntlet — connects to the same
// database as the same `hopper` role. With application_name unset they are one
// undifferentiated block in pg_stat_activity. On 2026-08-21 the publisher sat
// at 90 of max_connections=100 with 64 of those idle, and there was no way to
// tell which service was holding them; the answer had to be inferred from pool
// sizes. A default here would have been silently accepted by every caller and
// left the same hole, so it is a required argument.
type AppName string

// maxAppNameBytes is PostgreSQL's NAMEDATALEN-1. Longer values are accepted by
// the server and silently truncated, which is worse than refusing them: two
// services sharing a 63-byte prefix become indistinguishable again.
const maxAppNameBytes = 63

func (a AppName) valid() error {
	switch {
	case a == "":
		return errors.New("hopper: application name is required (see hopper.AppName)")
	case len(a) > maxAppNameBytes:
		return fmt.Errorf("hopper: application name %q is %d bytes; PostgreSQL truncates at %d",
			string(a), len(a), maxAppNameBytes)
	}
	// PostgreSQL replaces non-printable and non-ASCII bytes in application_name
	// with '?', so reject them here rather than ship a name full of question marks.
	for i := range len(a) {
		if c := a[i]; c < 0x20 || c > 0x7e {
			return fmt.Errorf("hopper: application name %q has a non-printable-ASCII byte at %d", string(a), i)
		}
	}
	return nil
}

// Open connects to the registry. DSNs starting with postgres:// or
// postgresql:// use PostgreSQL; everything else is treated as a SQLite path.
// app names the calling service and is required; see AppName. It is recorded
// as application_name on PostgreSQL and stamped as sighting relayer provenance
// on both backends, so a service cannot become anonymous by switching stores.
func Open(ctx context.Context, dsn string, app AppName) (*DB, error) {
	if err := app.valid(); err != nil {
		return nil, err
	}
	var (
		db  *DB
		err error
	)
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		db, err = openPG(ctx, dsn, app)
	} else {
		db, err = openSQLite(ctx, dsn)
	}
	if err != nil {
		return nil, err
	}
	db.app = app
	return db, nil
}

// Close releases all connections.
func (db *DB) Close() {
	if db.pool != nil {
		db.pool.Close()
	}
	if db.lite != nil {
		if err := db.lite.Close(); err != nil {
			slog.Debug("close sqlite failed", "error", err)
		}
	}
}

// Pool returns the underlying PostgreSQL connection pool, or nil for SQLite.
func (db *DB) Pool() *pgxpool.Pool { return db.pool }

// migrationLockKey serialises schema migration across every process that
// migrates one schema: the lock taken is this key hashed with the schema the
// connection migrates (migrationLock), so hoppers sharing a schema exclude
// one another while separate schemas in one database, such as the tests'
// disposable ones, never do. A process that loses the lock skips migrating,
// and losing it to a different schema would leave its own uncreated.
//
// The value spells "HOPPER"; it is arbitrary and only has to be agreed.
const migrationLockKey int64 = 0x484F50504552

// migrationLock is the advisory lock key for the connection's schema.
const migrationLock = `hashtextextended(current_schema(), $1)`

// errMigrationLocked reports that another process is already migrating.
var errMigrationLocked = errors.New("hopper: another process holds the migration lock")

// tryMigrationLock takes the advisory lock that makes one hopper the only
// migrator, returning a release function and whether it was acquired.
//
// A PostgreSQL SESSION advisory lock is the right primitive here, and the
// alternatives are not:
//
//   - It is not transactional, so it coexists with CREATE INDEX CONCURRENTLY,
//     which cannot run inside a transaction. A transaction-scoped lock would be
//     unusable for exactly the DDL that most needs protecting.
//   - The server releases it when the session ends, crash included, so there is
//     no stale-lock recovery path to get wrong — which is where a hand-rolled
//     lock table rots.
//
// It is a TRY, never a wait. Queueing behind another migrator is what produced
// the 2026-08-24 incident: index migrations run with lock_timeout = 0 and so
// wait forever, and a maintenance command sat 22 minutes in silence trying to
// DROP an index the production hopper was 24 minutes into building.
//
// This is also what makes invalidPGIndex sound rather than lucky. That check
// reads indisvalid = false as "left broken by a crash", which is equally the
// state of an index another process is building right now; the two were
// indistinguishable, so a second migrator would destroy the first one's work
// and rebuild it. Under this lock no other migrator can be mid-build, and a
// crashed one's session death has already released the lock — so the predicate
// means what the code always assumed it meant.
func (db *DB) tryMigrationLock(ctx context.Context) (release func(), acquired bool, err error) {
	if db.pool == nil {
		return func() {}, true, nil // SQLite: one file, one process, no contention
	}
	// This connection is held for the whole migration, so the pool must be able
	// to supply a second one for the migration's own statements. At MaxConns=1
	// it cannot, and the failure is a silent forever-wait on the pool semaphore
	// with nothing blocked server-side -- 45 minutes of `hopper load` reporting
	// "Migrating database" on 2026-09-08. Refuse up front and name the knob.
	if maxConns := db.pool.Config().MaxConns; maxConns < 2 {
		return nil, false, fmt.Errorf(
			"hopper: migrating needs at least 2 connections but this pool allows %d; "+
				"add pool_max_conns=8 to the DSN", maxConns)
	}
	conn, err := db.pool.Acquire(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("hopper: acquire migration lock connection: %w", err)
	}
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(`+migrationLock+`)`, migrationLockKey).Scan(&got); err != nil {
		conn.Release()
		return nil, false, fmt.Errorf("hopper: take migration lock: %w", err)
	}
	if !got {
		conn.Release()
		return nil, false, nil
	}
	return func() {
		// context.WithoutCancel: the lock must be released even when the caller
		// is unwinding a cancelled context, or it lingers until the pool
		// eventually recycles the connection.
		if _, uerr := conn.Exec(context.WithoutCancel(ctx),
			`SELECT pg_advisory_unlock(`+migrationLock+`)`, migrationLockKey); uerr != nil {
			slog.Warn("failed to release migration lock; dropping connection", "error", uerr)
			conn.Conn().Close(context.WithoutCancel(ctx)) //nolint:errcheck,gosec // discarding the tainted conn
		}
		conn.Release()
	}, true, nil
}

// Migrate creates the schema if it does not exist.
//
// It is a no-op when another process is already migrating: the schema is that
// process's responsibility, and the caller waiting on it is the failure mode
// this lock exists to prevent.
func (db *DB) Migrate(ctx context.Context) error {
	release, acquired, err := db.tryMigrationLock(ctx)
	if err != nil {
		return err
	}
	if !acquired {
		slog.Warn("another hopper holds the migration lock; skipping migration")
		return nil
	}
	defer release()

	if db.pool != nil {
		if err := db.migratePG(ctx); err != nil {
			return err
		}
	} else {
		if err := db.migrateSQLite(ctx); err != nil {
			return err
		}
	}
	return nil
}

// MigrateServing applies the migrations a server needs before it can accept
// work and returns a function that performs the remaining, deferrable
// migrations — index drops/creates and ANALYZE. The caller should run that
// function in the background after it begins serving: a missing index only
// makes queries slower, never wrong, and building one on a large table can
// take many minutes — long enough to strand workers if it blocks startup.
// The returned function retries on failure until ctx is cancelled; serving
// is more important than finishing the index work (logical-replica COPY can
// hold ACCESS SHARE for hours). On SQLite everything is applied up front
// (local databases are small and have no serving-gap concern) and the
// returned function is a no-op.
func (db *DB) MigrateServing(ctx context.Context) (func(context.Context) error, error) {
	if db.pool != nil {
		release, acquired, err := db.tryMigrationLock(ctx)
		if err != nil {
			return nil, err
		}
		if !acquired {
			// Another hopper is migrating. Serving the current schema beats
			// blocking startup on someone else's index build, which is the
			// judgement this whole path already makes about deferrable DDL.
			slog.Warn("another hopper holds the migration lock; serving without migrating")
			return func(context.Context) error { return nil }, nil
		}
		// allowRewrite is false: the serving path must never run a
		// table-rewriting migration on a populated samples table, since the
		// ACCESS EXCLUSIVE lock would freeze every reader and writer for the
		// length of the rewrite. Such a migration is deferred to `hopper init`.
		build, err := db.migrateServingPG(ctx, false)
		release()
		if err != nil {
			return nil, err
		}
		// The lock is retaken per attempt rather than held across the whole
		// background build: an attempt can retry for minutes, and pinning a
		// pool connection for that long to guard work that is not yet running
		// costs more than it protects. Contention returns errMigrationLocked,
		// which retryDeferredMigrations already treats as "try again later" —
		// the retry loop is the backoff this needs.
		return func(ctx context.Context) error {
			return retryDeferredMigrations(ctx, db.lockedBuild(build))
		}, nil
	}
	if err := db.migrateSQLite(ctx); err != nil {
		return nil, err
	}
	return func(context.Context) error { return nil }, nil
}

const (
	indexMigrationRetry    = 15 * time.Second
	indexMigrationRetryMax = 5 * time.Minute
)

// lockedBuild wraps a deferred migration step so it runs only while this
// process holds the migration lock, and reports contention as a retryable
// error rather than silently doing nothing.
func (db *DB) lockedBuild(build func(context.Context) error) func(context.Context) error {
	return func(ctx context.Context) error {
		release, acquired, err := db.tryMigrationLock(ctx)
		if err != nil {
			return err
		}
		if !acquired {
			return errMigrationLocked
		}
		defer release()
		return build(ctx)
	}
}

// retryDeferredMigrations keeps trying index/ANALYZE DDL until it succeeds or
// the process is shutting down. Failures are logged and swallowed: the server
// is already accepting work, and a lock timeout behind replica tablesync must
// not become a crash loop.
func retryDeferredMigrations(ctx context.Context, build func(context.Context) error) error {
	backoff := indexMigrationRetry
	for attempt := 1; ; attempt++ {
		err := build(ctx)
		if err == nil {
			return nil
		}
		// Contention is not a failure: another hopper is doing this work, and
		// saying "failed" about it would put a false alarm in the log every
		// time two processes start together.
		if errors.Is(err, errMigrationLocked) {
			slog.Info("another hopper is migrating; deferring background index migration",
				"attempt", attempt, "retry_in", backoff)
		} else {
			slog.Warn("background index migration failed; retrying (serving continues)",
				"attempt", attempt, "retry_in", backoff, "error", err)
		}
		select {
		case <-ctx.Done():
			slog.Warn("background index migration abandoned", "error", ctx.Err(), "last_error", err)
			return nil
		case <-time.After(backoff):
		}
		if backoff < indexMigrationRetryMax {
			backoff *= 2
			if backoff > indexMigrationRetryMax {
				backoff = indexMigrationRetryMax
			}
		}
	}
}

// DeleteAll removes all rows from reports and samples, preserving the schema.
func (db *DB) DeleteAll(ctx context.Context) error {
	var err error
	if db.pool != nil {
		err = db.deleteAllPG(ctx)
	} else {
		err = db.deleteAllSQLite(ctx)
	}
	if err == nil {
		db.flushLookups()
	}
	return err
}

// InsertSample adds a sample. Duplicate SHA256 values are silently ignored.
func (db *DB) InsertSample(ctx context.Context, s *Sample) error {
	_, err := db.InsertSampleNew(ctx, s)
	return err
}

// isLowerHexSHA256 returns true if s is exactly 64 lowercase hex characters.
// SHA256 is case-insensitive by value but case-sensitive as a TEXT column,
// so enforcing a single canonical form prevents accidental UNIQUE-constraint
// bypass via mixed-case duplicates.
func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// emptySHA256 is the SHA-256 of zero bytes. Every 0-byte file hashes to it,
// whatever its name, pool, or archive, which makes it the one check that
// recognizes an empty file even where the byte count is not carried.
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// MinSampleSize is the smallest file worth a row. Below it there is nothing to
// classify — a marker, a newline, a stub — and every such file costs the same
// row, the same queue slot, and the same worker round-trip as a real sample.
// The corpus walk applies a stricter floor of its own (minFileSize); this is
// the floor every other ingest path shares.
const MinSampleSize = 6

// validSample enforces the minimum fields required for a sample row to
// carry analytical value: a non-empty sha256 and a non-empty path (real or
// virtual). Empty paths are the main historical source of junk rows. Strict
// lowercase-hex enforcement on sha256 lives at the edges (API validator,
// archive explode) and at the Postgres CHECK constraint — this guard stays
// loose so tests can use short mock shas.
//
// Trivially small files are rejected here rather than at each caller: they
// carry too few bytes to classify, and a 0-byte file is the same row under
// every name it arrives under. A row whose SizeBytes is unset is not treated
// as empty — callers that never learned the size still get their row — but the
// 0-byte digest is refused on its own, since it can only mean an empty file.
func validSample(s *Sample) bool {
	if s == nil || s.SHA256 == "" || s.Path == "" {
		return false
	}
	if s.SHA256 == emptySHA256 {
		return false
	}
	return s.SizeBytes == 0 || s.SizeBytes >= MinSampleSize
}

// normalizeLabel canonicalizes the legacy alias and rewrites an unset label to labelUnknown, the canonical
// no-claims value. Both mean "nothing has claimed this sample", but only
// 'unknown' is selectable: every triage query matches the four pool labels
// exactly, so a row stored as "" is invisible to all of them, to the cascade
// backfill, and to the sighted-promotion arm of relabelFromPools. Nothing
// repairs it afterwards either — labelRank scores "" and 'unknown' alike, and
// the upsert promotes only on a strictly greater rank, so a later write
// carrying 'unknown' leaves the "" in place.
//
// The column is NOT NULL DEFAULT 'unknown', but every insert names the label
// column explicitly, so the default never fires and a caller that leaves
// Sample.Label at Go's zero value writes "". This is the guard that makes the
// zero value mean what it reads as.
//
// Applied at the write boundaries rather than inside each backend's SQL, so the
// rule reads the same on both: InsertSampleNew and InsertSampleBatch cover the
// public entry points, sampleStagingRows covers the PG batch and member-staging
// paths that bypass them, and storeResultSQLite covers the SQLite member path.
func normalizeLabel(s *Sample) {
	if s != nil {
		s.Label = CanonicalLabel(s.Label)
		if s.Label == "" {
			s.Label = labelUnknown
		}
	}
}

// InsertSampleNew adds a sample and reports whether the row was actually inserted
// (true) or was a duplicate that was silently skipped (false). Samples with an
// empty sha256 or path are rejected — callers should have derived both before
// reaching the DB layer.
func (db *DB) InsertSampleNew(ctx context.Context, s *Sample) (bool, error) {
	if !validSample(s) {
		slog.Warn("rejecting invalid sample", "sha256", s.SHA256, "path", s.Path)
		return false, nil
	}
	normalizeLabel(s)
	if db.pool != nil {
		ok, err := db.insertSampleNewPG(ctx, s)
		if err == nil {
			db.forgetSample(s)
			err = db.reconcileSampleLocations(ctx, []*Sample{s})
		}
		return ok, err
	}
	ok, err := db.insertSampleNewSQLite(ctx, s)
	if err == nil {
		db.forgetSample(s)
		err = db.reconcileSampleLocations(ctx, []*Sample{s})
	}
	return ok, err
}

// InsertSampleBatch inserts multiple samples in a single transaction/COPY.
// Returns the number of new rows inserted (duplicates are silently skipped).
// Much faster than calling InsertSampleNew in a loop, especially for SQLite
// where each individual INSERT acquires the single-writer lock.
// Samples failing validSample are dropped before reaching the DB; their
// count is logged at warn level so the ingest source can be traced.
func (db *DB) InsertSampleBatch(ctx context.Context, samples []*Sample) (inserted int64, needsAnalysis []string, err error) {
	if len(samples) == 0 {
		return 0, nil, nil
	}
	valid := samples[:0]
	var skipped int
	for _, s := range samples {
		if !validSample(s) {
			skipped++
			continue
		}
		normalizeLabel(s)
		valid = append(valid, s)
	}
	if skipped > 0 {
		slog.Warn("dropped invalid samples from batch", "skipped", skipped, "batch", len(samples))
	}
	if len(valid) == 0 {
		return 0, nil, nil
	}
	if db.pool != nil {
		n, need, err := db.insertSampleBatchPG(ctx, valid)
		if err == nil {
			db.forgetSamples(valid)
			err = db.reconcileSampleLocations(ctx, valid)
		}
		return n, need, err
	}
	n, need, err := db.insertSampleBatchSQLite(ctx, valid)
	if err == nil {
		db.forgetSamples(valid)
		err = db.reconcileSampleLocations(ctx, valid)
	}
	return n, need, err
}

// UpsertLocation records an observation of a sample at a path. On a
// duplicate (sha256, path) pair, last_seen_at is bumped to now() and
// mtime is refreshed if the caller provided one.
func (db *DB) UpsertLocation(ctx context.Context, loc *SampleLocation) error {
	if loc == nil || loc.SHA256 == "" || loc.Path == "" || loc.SHA256 == emptySHA256 {
		return nil
	}
	var err error
	if db.pool != nil {
		err = db.upsertLocationPG(ctx, loc)
	} else {
		err = db.upsertLocationSQLite(ctx, loc)
	}
	if err != nil {
		return err
	}
	if outer := ArchivePathOf(loc.Path); loc.ParentSHA256 != "" && outer != "" {
		return db.reconcileRetiredMemberPaths(ctx, []memberOrigin{{loc.ParentSHA256, outer}})
	}
	return nil
}

// UpsertLocationBatch records many observations in one round-trip — the same
// upsert as UpsertLocation, applied to every row. It is the write path for a
// producer that exploded a container itself (e.g. forager unpacking an ISO) and
// needs to attach thousands of containment edges at once. Rows with an empty
// sha256 or path are dropped, as are rows for the 0-byte digest — validSample
// refuses that sample, so a location for it could only ever dangle. As with UpsertLocation, ON CONFLICT never rewrites
// parent_sha256: a standalone (sha, path) already recorded keeps its identity, so
// a containment edge must carry its own distinct in-archive path.
func (db *DB) UpsertLocationBatch(ctx context.Context, locs []*SampleLocation) error {
	valid := locs[:0]
	for _, l := range locs {
		if l != nil && l.SHA256 != "" && l.Path != "" && l.SHA256 != emptySHA256 {
			valid = append(valid, l)
		}
	}
	if len(valid) == 0 {
		return nil
	}
	var err error
	if db.pool != nil {
		err = db.upsertLocationBatchPG(ctx, valid)
	} else {
		err = db.upsertLocationBatchSQLite(ctx, valid)
	}
	if err != nil {
		return err
	}
	var origins []memberOrigin
	for _, loc := range valid {
		if outer := ArchivePathOf(loc.Path); loc.ParentSHA256 != "" && outer != "" {
			origins = append(origins, memberOrigin{loc.ParentSHA256, outer})
		}
	}
	return db.reconcileRetiredMemberPaths(ctx, origins)
}

// PathInsideArchive returns the segment of an archive-member sample's
// stored path that follows the last "!!" separator (cleave's archive-
// member delimiter). Empty for paths without a delimiter.
func PathInsideArchive(samplePath string) string {
	idx := strings.LastIndex(samplePath, "!!")
	if idx < 0 {
		return ""
	}
	return samplePath[idx+2:]
}

// ArchivePathOf returns the on-disk archive path of a member — everything
// before the first "!!" delimiter — or "" for a top-level (non-member) path.
// The complement of PathInsideArchive; nesting is one level in practice, so the
// first delimiter is the archive boundary.
func ArchivePathOf(samplePath string) string {
	before, _, ok := strings.Cut(samplePath, "!!")
	if !ok {
		return ""
	}
	return before
}

// Errors returned by StreamArchiveMember (and the ExtractFromArchive wrapper)
// so HTTP callers can map them to status codes before any bytes are written.
var (
	// ErrArchiveMemberNotFound is returned when innerPath is absent.
	ErrArchiveMemberNotFound = errors.New("path not found in archive")
	// ErrArchiveMemberTooLarge is returned when the member exceeds maxBytes.
	ErrArchiveMemberTooLarge = errors.New("file too large")
	// ErrArchiveEncrypted is returned when an archive could not be opened or
	// decoded with any known password (almost always an encrypted sample whose
	// password is not in the list, or a corrupt archive).
	ErrArchiveEncrypted = errors.New("could not decrypt archive")
	// ErrUnsupportedArchive is returned when the container, a nested container,
	// or its compression is a type StreamArchiveMember does not handle. Wraps
	// every "unsupported …" path so the HTTP layer maps them all to 415 rather
	// than letting the nested/compression variants leak into a 500.
	ErrUnsupportedArchive = errors.New("unsupported archive")
)

func streamTarMember(r io.Reader, innerPath string, maxBytes int64, setLen func(int64), w io.Writer) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: %s", ErrArchiveMemberNotFound, innerPath)
		}
		if err != nil {
			return fmt.Errorf("tar entry: %w", err)
		}
		if !archivePathMatches(hdr.Name, innerPath) {
			continue
		}
		if hdr.Size > maxBytes {
			return fmt.Errorf("%w (>%d bytes)", ErrArchiveMemberTooLarge, maxBytes)
		}
		setLen(hdr.Size)
		if _, err := io.Copy(w, io.LimitReader(tr, hdr.Size)); err != nil {
			return fmt.Errorf("stream entry: %w", err)
		}
		return nil
	}
}

func streamZipMember(src io.ReaderAt, size int64, innerPath string, maxBytes int64, setLen func(int64), w io.Writer) error {
	zr, err := zip.NewReader(src, size)
	if err != nil {
		return fmt.Errorf("zip open: %w", err)
	}
	for _, f := range zr.File {
		if !archivePathMatches(f.Name, innerPath) {
			continue
		}
		if maxBytes >= 0 && f.UncompressedSize64 > uint64(maxBytes) {
			return fmt.Errorf("%w (>%d bytes)", ErrArchiveMemberTooLarge, maxBytes)
		}
		if f.UncompressedSize64 > math.MaxInt64 {
			return fmt.Errorf("%w (>%d bytes)", ErrArchiveMemberTooLarge, maxBytes)
		}
		n := int64(f.UncompressedSize64)
		// Stored entries are raw bytes in the archive: copy the file region
		// directly so io.Copy to a TCP socket uses sendfile(2). io.LimitReader
		// over an *os.File is recognised by the kernel-copy fast path; a
		// bytes.Reader (tests) falls through to the generic copy below.
		if file, ok := src.(*os.File); ok && f.Method == zip.Store {
			if off, derr := f.DataOffset(); derr == nil {
				if _, serr := file.Seek(off, io.SeekStart); serr == nil {
					setLen(n)
					if _, cerr := io.Copy(w, io.LimitReader(file, n)); cerr != nil {
						return fmt.Errorf("stream entry: %w", cerr)
					}
					return nil
				}
			}
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("zip entry open: %w", err)
		}
		setLen(n)
		_, cerr := io.Copy(w, io.LimitReader(rc, n))
		_ = rc.Close() //nolint:errcheck // read-only stream, close error ignored
		if cerr != nil {
			return fmt.Errorf("stream entry: %w", cerr)
		}
		return nil
	}
	return fmt.Errorf("%w: %s", ErrArchiveMemberNotFound, innerPath)
}

// ExtractFromArchive is a buffering convenience wrapper over
// StreamArchiveMember for callers that want the member as a byte slice (it
// holds only the single member in memory, never the whole archive). The hot
// download path uses StreamArchiveMember directly.
func ExtractFromArchive(archive []byte, fileType, innerPath string, maxBytes int64) ([]byte, error) {
	var buf bytes.Buffer
	err := StreamArchiveMember(bytes.NewReader(archive), int64(len(archive)), fileType, innerPath, maxBytes, func(n int64) {
		buf.Grow(int(n))
	}, &buf)
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// archivePathMatches accepts an exact match or a match after stripping the
// conventional one-level "package/" or "./" prefix that npm/pypi archives
// wrap their content in. Cleave records the post-strip path so the inner-
// path string we get rarely matches the in-archive header verbatim.
func archivePathMatches(headerName, want string) bool {
	headerName = strings.TrimPrefix(headerName, "./")
	if headerName == want {
		return true
	}
	if _, rest, ok := strings.Cut(headerName, "/"); ok && rest == want {
		return true
	}
	return false
}

// LocationsForSHA returns every known observation of the given sample,
// most recently seen first. Empty slice (not error) when unknown.
func (db *DB) LocationsForSHA(ctx context.Context, sha256 string) ([]*SampleLocation, error) {
	if db.pool != nil {
		return db.locationsForSHAPG(ctx, sha256)
	}
	return db.locationsForSHASQLite(ctx, sha256)
}

// DonorLocationsForSHA returns up to limit top-level locations of sha256 inside
// pool — link candidates for a move whose destination is in that pool.
//
// Unordered on purpose. The caller wants any live copy on the destination's
// dataset, not a particular one, and every candidate is verified after linking
// and falls back to a copy if it fails (see publishMoveLink). Ordering the
// matches would reintroduce the cost this exists to avoid: the empty file has
// ~363k locations under incoming/ alone, so "sort them and take four" is a sort
// of hundreds of thousands of rows, while "stop after four" is four index
// entries. See idx_sl_donor for why the pool bound is a collation-pinned range
// rather than a LIKE.
func (db *DB) DonorLocationsForSHA(ctx context.Context, sha256, pool string, limit int) ([]*SampleLocation, error) {
	if pool == "" || limit <= 0 {
		return nil, nil
	}
	if db.pool != nil {
		return db.donorLocationsForSHAPG(ctx, sha256, pool, limit)
	}
	return db.donorLocationsForSHASQLite(ctx, sha256, pool, limit)
}

// TopLevelLocationsRecorded reports whether sha256 has a top-level location at
// each of two exact paths, in one round trip.
//
// This is the question a move's compare-and-swap actually asks — "is the path I
// am moving from, or the one I am moving to, in the catalog" — and asking it
// directly is why it costs two probes of idx_sl_location_key, the
// (sha256, path) unique index. Its caller used to answer it by pulling every
// location for the sha back and comparing paths in Go, which for a widely
// duplicated sha means millions of rows, an on-disk sort, and gigabytes on
// the wire to produce two booleans. Fan-out is savagely skewed — p50 is 1 location, the empty file sits
// in ~7.2M — so any form proportional to locations is a timeout on exactly the
// tiny ubiquitous files a hot-pool drain has the most of.
func (db *DB) TopLevelLocationsRecorded(ctx context.Context, sha256, first, second string) (firstOK, secondOK bool, err error) {
	if db.pool != nil {
		return db.topLevelLocationsRecordedPG(ctx, sha256, first, second)
	}
	return db.topLevelLocationsRecordedSQLite(ctx, sha256, first, second)
}

// TopLevelLocationsForSHA returns the active on-disk locations for sha256.
// Archive-member observations are excluded because their paths are virtual.
func (db *DB) TopLevelLocationsForSHA(ctx context.Context, sha256 string) ([]*SampleLocation, error) {
	if db.pool != nil {
		return db.topLevelLocationsForSHAPG(ctx, sha256)
	}
	return db.topLevelLocationsForSHASQLite(ctx, sha256)
}

// RetiredLocationsForSHA returns location-retirement events newest first.
func (db *DB) RetiredLocationsForSHA(ctx context.Context, sha256 string) ([]*RetiredSampleLocation, error) {
	if db.pool != nil {
		return db.retiredLocationsForSHAPG(ctx, sha256)
	}
	return db.retiredLocationsForSHASQLite(ctx, sha256)
}

// PromotePrimaryLocation replaces a stale canonical path with a known active
// top-level location. The old path predicate makes this a compare-and-swap, so
// a concurrent move or walk cannot be overwritten by a serving request.
func (db *DB) PromotePrimaryLocation(ctx context.Context, sha256, oldPath, newPath string) (bool, error) {
	var ok bool
	var err error
	if db.pool != nil {
		ok, err = db.promotePrimaryLocationPG(ctx, sha256, oldPath, newPath)
	} else {
		ok, err = db.promotePrimaryLocationSQLite(ctx, sha256, oldPath, newPath)
	}
	if err == nil {
		db.forgetSHA(sha256)
	}
	return ok, err
}

// ReactivatePrimaryLocation restores a physically verified canonical path that
// was previously marked or pruned as missing. If prune retired the active row,
// its latest metadata is copied back from the append-only history ledger.
func (db *DB) ReactivatePrimaryLocation(ctx context.Context, sha256, path string) (bool, error) {
	var ok bool
	var err error
	if db.pool != nil {
		ok, err = db.reactivatePrimaryLocationPG(ctx, sha256, path)
	} else {
		ok, err = db.reactivatePrimaryLocationSQLite(ctx, sha256, path)
	}
	if err == nil {
		db.forgetSHA(sha256)
	}
	return ok, err
}

// OldestIncomingLocations returns top-level files in the hot incoming/ pool,
// oldest first_seen_at first — when hopper catalogued the path, not the mtime
// its producer wrote. before provides a finalization grace period and limit
// bounds each drain batch.
//
// first_seen_at is the only clock that orders the whole pool: it is NOT NULL,
// hopper sets it, and no producer or archive can backdate itself to the head
// of the drain queue. Ordering on mtime silently dropped every direct-inserted
// row (NULL mtime) and let restored archive members claim the epoch.
//
// class splits the pool into the two populations a drain has to treat
// differently; see [IncomingClass].
func (db *DB) OldestIncomingLocations(ctx context.Context, q IncomingQuery) ([]*IncomingLocation, error) {
	if q.Limit <= 0 {
		return nil, nil
	}
	if err := q.Class.valid(); err != nil {
		return nil, err
	}
	if db.pool != nil {
		return db.oldestIncomingLocationsPG(ctx, q)
	}
	return db.oldestIncomingLocationsSQLite(ctx, q)
}

// IncomingQuery selects one page of the hot-pool drain feed.
type IncomingQuery struct {
	// Before is the grace-period cutoff: only rows catalogued before this are
	// returned, so a file the walk saw seconds ago and may still be writing is
	// left alone.
	Before time.Time
	// After resumes where a previous page stopped. The zero value starts at the
	// oldest row.
	After IncomingCursor
	Class IncomingClass
	Limit int
}

// IncomingCursor is a keyset position in the drain feed, matching its sort
// order. It exists so a drain can step past rows it has already dealt with —
// including ones it could not move.
//
// That second part is the point. A location whose bytes are gone but whose row
// survives is refused on every attempt and stays at the head of an oldest-first
// feed forever. Without a cursor those accumulate until a whole page is nothing
// but refusals, at which point the drain concludes there is no actionable work
// and stops — permanently, because a restart re-reads the same head. The hot
// pool then fills with nobody watching.
type IncomingCursor struct {
	FirstSeenAt time.Time
	SHA256      string
	Path        string
}

// IsZero reports whether the cursor is unset, meaning "start at the oldest row".
func (c IncomingCursor) IsZero() bool { return c.FirstSeenAt.IsZero() && c.SHA256 == "" }

// IncomingClass selects which half of the hot pool a drain feed returns.
//
// The two are not interchangeable work. An IncomingUnknown sample is live work:
// it has not been judged yet, moving it to pending/ is a real cross-pool byte
// copy, and it will be slower to re-read when a worker finally gets to it. An
// IncomingClassified sample is finished — it already belongs in good/, bad/,
// sighted/, inconclusive/, or dual-use/, it is only still on the hot pool because nothing ever
// relocated it, and moving it is usually free: its destination pool already
// holds the same bytes, so the move publishes by hard link instead of copying.
//
// A drain should therefore always evict the classified half first. Measured
// 2026-09-01, that half was 4.0M rows and 914 GB of a 3.4 TB pool — a fifth of
// the pool that no amount of draining the unknown half would ever reclaim.
type IncomingClass string

const (
	IncomingUnknown    IncomingClass = "unknown"
	IncomingClassified IncomingClass = "classified"
)

func (c IncomingClass) valid() error {
	switch c {
	case IncomingUnknown, IncomingClassified:
		return nil
	}
	return fmt.Errorf("hopper: unknown incoming class %q", c)
}

// IncomingLocation is one drainable observation in the hot pool: where the
// bytes are, when hopper first saw them there, and the label that decides where
// they belong. Label is what a caller echoes back as its ruling, which is why
// this carries it rather than reusing [SampleLocation].
type IncomingLocation struct {
	FirstSeenAt time.Time
	Mtime       *time.Time
	SHA256      string
	Path        string
	Label       string
}

// DuplicateLocationSHAs returns sha256s that have more than one live top-level
// location, in ascending sha order after afterSHA so a sweep can resume.
//
// More than one location is not itself a fault: it records that the same bytes
// were genuinely observed in two places, which is real provenance. What it also
// means is that the pool may be storing those bytes twice, and where both
// copies sit on one filesystem that second copy is pure waste — measured
// 2026-09-01, 4.0M redundant rows and 1.36 TB inside good/ alone.
func (db *DB) DuplicateLocationSHAs(ctx context.Context, afterSHA string, limit int) ([]string, error) {
	if limit <= 0 {
		return nil, nil
	}
	if db.pool != nil {
		return db.duplicateLocationSHAsPG(ctx, afterSHA, limit)
	}
	return db.duplicateLocationSHAsSQLite(ctx, afterSHA, limit)
}

func (db *DB) PrepareLocationMove(
	ctx context.Context, sha256, oldRel, newRel string, relabel *LocationRelabel, expected string,
) (bool, error) {
	if relabel != nil {
		canonical := *relabel
		canonical.Label = CanonicalLabel(canonical.Label)
		relabel = &canonical
	}
	var ok bool
	var err error
	if db.pool != nil {
		ok, err = db.prepareLocationMovePG(ctx, sha256, oldRel, newRel, relabel, expected)
	} else {
		ok, err = db.prepareLocationMoveSQLite(ctx, sha256, oldRel, newRel, relabel, expected)
	}
	if err == nil {
		db.forgetSHA(sha256)
	}
	// A triage ruling of bad (cyclotron's "cyclotron:sighted-pinned" and the
	// rest arrive here via /v1/triage/rulings) is the commonest conviction there is.
	if err == nil && ok && relabel != nil && relabel.Label == labelBad {
		db.rescanSiblingsOfConvicted(ctx, sha256)
	}
	return ok, err
}

func (db *DB) FinishLocationMove(ctx context.Context, sha256, oldRel, newRel string) (bool, error) {
	if err := db.rebaseLocationMembers(ctx, sha256, oldRel, newRel); err != nil {
		return false, err
	}
	var ok bool
	var err error
	if db.pool != nil {
		ok, err = db.finishLocationMovePG(ctx, sha256, oldRel, newRel)
	} else {
		ok, err = db.finishLocationMoveSQLite(ctx, sha256, oldRel, newRel)
	}
	if err == nil {
		db.forgetSHA(sha256)
	}
	return ok, err
}

// PruneSafetyExceeded is returned by PruneMissingLocations when the
// number of rows that would be deleted exceeds the maxFraction safety
// cap. The error carries the counts so the caller can decide whether
// to retry with force=true after a sanity check.
type PruneSafetyExceeded struct { //nolint:errname // follows context.DeadlineExceeded convention
	Total       int     // total sample_locations rows under the data root
	Victims     int     // rows whose path no longer exists
	MaxFraction float64 // configured safety cap, e.g. 0.40
}

func (e *PruneSafetyExceeded) Error() string {
	pct := 0.0
	if e.Total > 0 {
		pct = 100 * float64(e.Victims) / float64(e.Total)
	}
	return fmt.Sprintf(
		"hopper: prune would remove %d of %d rows (%.1f%%) which exceeds %.0f%% safety cap",
		e.Victims, e.Total, pct, e.MaxFraction*100,
	)
}

// PruneMissingLocations removes sample_locations rows whose path no longer
// exists on disk. Walks every location row and stats each path; removes
// rows where stat returns ENOENT. Other stat errors (permission, etc) are
// logged but the row is preserved.
//
// Refuses to proceed if the planned prune exceeds maxFraction of the rows
// under dataRoot, returning *PruneSafetyExceeded without modifying the
// database. Pass maxFraction=1.0 (or higher) to disable the safety check.
//
// Use after migrating files to a new layout, or any operation that moves
// files outside the normal hopper-load lifecycle. Safe to interrupt — runs
// in batches so a kill at the wrong moment leaves a partial prune at worst.
//
// Returns the number of rows removed.
func (db *DB) PruneMissingLocations(ctx context.Context, dataRoot string, maxFraction float64) (int, error) {
	if dataRoot == "" {
		return 0, errors.New("hopper: PruneMissingLocations requires a non-empty dataRoot")
	}
	if maxFraction <= 0 {
		return 0, errors.New("hopper: PruneMissingLocations requires maxFraction > 0")
	}
	absRoot, err := filepath.Abs(dataRoot)
	if err != nil {
		return 0, fmt.Errorf("hopper: resolve dataRoot: %w", err)
	}
	if db.pool != nil {
		n, err := db.pruneMissingLocationsPG(ctx, absRoot, maxFraction)
		if err == nil && n > 0 {
			db.flushLookups()
		}
		return n, err
	}
	n, err := db.pruneMissingLocationsSQLite(ctx, absRoot, maxFraction)
	if err == nil && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// prunePathResolve resolves a stored sample_locations path to an on-disk path
// for prune. Locations store paths relative to the data root (the current
// layout), but an absolute path is still accepted and taken as-is. The result
// must stay within absRoot: a relative path that climbs out with ".." or a
// stray absolute path outside the tree returns ok=false so prune never stats —
// and therefore never deletes — a row for a file it cannot safely account for.
func prunePathResolve(absRoot, path string) (resolved string, ok bool) {
	if filepath.IsAbs(path) {
		resolved = filepath.Clean(path)
	} else {
		resolved = filepath.Join(absRoot, path)
	}
	if resolved != absRoot && !strings.HasPrefix(resolved, absRoot+string(filepath.Separator)) {
		return "", false
	}
	return resolved, true
}

// RepairMissingStats summarizes one repair-missing pass.
type RepairMissingStats struct {
	Checked      int // distinct skip='missing' standalone samples examined
	Fixed        int // samples whose bytes were found and skip/path repaired (or would be, in dry-run)
	StillMissing int // samples for which no candidate path resolved on disk
}

// missingCandidate is one path worth stat-ing for a skip='missing' sample:
// either its own samples.path (which may have gone stale since it was last
// marked missing — worth re-checking, not just trusting the flag) or a row
// from sample_locations (a hardlink into another pool dir, or a location
// recorded before/after the one that got marked missing).
type missingCandidate struct {
	lastSeenAt time.Time // zero for the samples.path candidate itself
	path       string
}

// pickRevivalPath chooses which on-disk candidate becomes the new
// authoritative samples.path for a revived sample. Preference: a path whose
// top-level pool directory matches the sample's current label (bad/good/
// sighted) — that is what "authoritative" means in this corpus, since
// relabelFromPools already treats pool directory as the source of truth for
// label. Failing that (label doesn't map to a pool dir, or none of the
// found paths sit under it), fall back to the most recently observed path;
// ties break on the path string for determinism.
func pickRevivalPath(label string, found []missingCandidate) string {
	if len(found) == 0 {
		return ""
	}
	if len(found) == 1 {
		return found[0].path
	}
	best := ""
	bestSeen := time.Time{}
	bestInPool := false
	for _, c := range found {
		inPool := label != "" && samplePathRoot(c.path) == label
		switch {
		case best == "":
			best, bestSeen, bestInPool = c.path, c.lastSeenAt, inPool
		case inPool && !bestInPool:
			best, bestSeen, bestInPool = c.path, c.lastSeenAt, inPool
		case inPool == bestInPool && c.lastSeenAt.After(bestSeen):
			best, bestSeen, bestInPool = c.path, c.lastSeenAt, inPool
		case inPool == bestInPool && c.lastSeenAt.Equal(bestSeen) && c.path < best:
			best, bestSeen, bestInPool = c.path, c.lastSeenAt, inPool
		}
	}
	return best
}

// RepairMissingLocations looks for on-disk bytes that back a skip='missing'
// sample and, when found, clears the skip and repoints samples.path at the
// authoritative location (see pickRevivalPath). Unlike ReconcilePools, this
// never re-walks the data root or re-runs cleave/atomscan — it only stats
// paths hopper already knows about (samples.path plus every row in
// sample_locations for that sha256), so it is safe to run at any time as a
// targeted backfill over the skip='missing' backlog.
//
// apply=false (dry-run) reports what would change without writing. Always
// dry-run in effect for a sample with no surviving candidate — those are
// left alone either way; only StillMissing counts them.
func (db *DB) RepairMissingLocations(ctx context.Context, dataRoot string, apply bool) (RepairMissingStats, error) {
	if dataRoot == "" {
		return RepairMissingStats{}, errors.New("hopper: RepairMissingLocations requires a non-empty dataRoot")
	}
	absRoot, err := filepath.Abs(dataRoot)
	if err != nil {
		return RepairMissingStats{}, fmt.Errorf("hopper: resolve dataRoot: %w", err)
	}
	var stats RepairMissingStats
	if db.pool != nil {
		stats, err = db.repairMissingLocationsPG(ctx, absRoot, apply)
	} else {
		stats, err = db.repairMissingLocationsSQLite(ctx, absRoot, apply)
	}
	if err == nil && apply && stats.Fixed > 0 {
		db.flushLookups()
	}
	return stats, err
}

// PackageVersionPresent reports whether Hopper holds retrievable top-level bytes
// for the exact package identity and version. It is a read-only probe: feed
// claims belong in the sightings ledger and do not change classification.
func (db *DB) PackageVersionPresent(ctx context.Context, purlBase, version string) (bool, error) {
	if purlBase == "" || version == "" {
		return false, nil
	}
	const pgQuery = `SELECT EXISTS (
		SELECT 1 FROM samples
		WHERE purl_base = $1 AND version = $2 AND parent = ''
		  AND path <> '' AND skip <> 'missing'
	)`
	if db.pool != nil {
		var present bool
		if err := db.pool.QueryRow(ctx, pgQuery, purlBase, version).Scan(&present); err != nil {
			return false, fmt.Errorf("hopper: probe package version: %w", err)
		}
		return present, nil
	}
	const sqliteQuery = `SELECT EXISTS (
		SELECT 1 FROM samples
		WHERE purl_base = ? AND version = ? AND parent = ''
		  AND path <> '' AND skip <> 'missing'
	)`
	var present bool
	if err := db.lite.QueryRowContext(ctx, sqliteQuery, purlBase, version).Scan(&present); err != nil {
		return false, fmt.Errorf("hopper: probe package version: %w", err)
	}
	return present, nil
}

// distinctVictimSHAs returns the unique sha256s among pruned locations, so the
// caller can mark any sample left with no surviving location as missing.
func distinctVictimSHAs(victims []pruneVictim) []string {
	seen := make(map[string]struct{}, len(victims))
	shas := make([]string, 0, len(victims))
	for _, v := range victims {
		if v.sha256 == "" {
			continue
		}
		if _, ok := seen[v.sha256]; ok {
			continue
		}
		seen[v.sha256] = struct{}{}
		shas = append(shas, v.sha256)
	}
	return shas
}

// SampleBySHA256 retrieves a sample by its hash.
// Returns ErrNotFound if no such sample exists.
func (db *DB) SampleBySHA256(ctx context.Context, sha256 string) (*Sample, error) {
	return db.lookupSampleBySHA256(ctx, sha256)
}

// SampleByPURL returns the most critical analyzed payload for a package version,
// or the newest analyzed payload when no version is supplied. The lowest level
// above -1 wins, then clean, then missing levels; ties prefer the newest analysis.
// base is the version-less canonical PURL (samples.purl_base);
// version, when non-empty, pins samples.version. This is the point lookup
// behind GET /api/sample?purl= — not the prism feed. Returns ErrNotFound
// when nothing matches.
func (db *DB) SampleByPURL(ctx context.Context, base, version string) (*Sample, error) {
	if base == "" {
		return nil, ErrNotFound
	}
	return db.lookupSampleByPURL(ctx, base, version)
}

// ProvenanceBySHA256 returns just the provenance sidecar bytes for a sample,
// without loading the heavy cleave_result/litmus_result columns SampleBySHA256
// pulls (the sidecar is excluded from the sample column set for exactly that
// reason). Returns ErrNotFound when the sample is unknown, and (nil, nil) when
// it exists but carries no sidecar.
func (db *DB) ProvenanceBySHA256(ctx context.Context, sha256 string) ([]byte, error) {
	if db.pool != nil {
		return db.provenanceBySHA256PG(ctx, sha256)
	}
	return db.provenanceBySHA256SQLite(ctx, sha256)
}

// SetProvenance writes the provenance sidecar for an existing sample, replacing
// whatever provenance the row carried, without touching the sample's bytes, path,
// label, or analysis. Reports whether a row matched — false when the sample is
// absent. Any merge policy (e.g. preserving a prior discovery wrapper while
// refreshing the registry snapshot, via [Sidecar.MergeRefresh]) is the caller's
// responsibility; this is the unconditional write. Scalar identity columns are
// filled only where currently empty, so a refresh never blanks a populated one.
func (db *DB) SetProvenance(ctx context.Context, s *Sample) (bool, error) {
	var ok bool
	var err error
	if db.pool != nil {
		ok, err = db.setProvenancePG(ctx, s)
	} else {
		ok, err = db.setProvenanceSQLite(ctx, s)
	}
	if err == nil {
		db.forgetSample(s)
	}
	return ok, err
}

// knownRetrievableSQL narrows a sha match to the rows whose bytes hopper can
// actually produce. Shared by both backends so the two can never disagree about
// what "known" means; appended to a query whose samples table is aliased `s`.
const knownRetrievableSQL = `
	  AND s.path <> ''
	  AND s.skip <> 'missing'
	  AND (s.parent = '' OR EXISTS (
	        SELECT 1 FROM sample_locations sl
	         WHERE sl.sha256 = s.sha256
	           AND sl.parent_sha256 <> ''
	           AND sl.rel IN ` + containmentRelsSQL + `))`

// triageServablePathSQL excludes samples whose bytes hopper cannot serve.
// Reference edges (rel=registry / rel=fetched) deliberately leave samples.path
// empty via [containmentColumns] — there is nothing on disk and nothing to
// extract — and without this filter triage queues hand those SHAs to cyclotron,
// which HEAD-probes /v1/files and logs a permanent "outside allowed directories"
// WARN for every one. Unaliased samples rows only; aliased forms spell
// `<alias>.path <> ”` inline. Partial indexes that back these selectors must
// carry the same predicate or the planner will not match them.
const triageServablePathSQL = ` AND path <> ''`

// KnownSHA256 returns the subset of the given digests whose bytes hopper can
// actually produce, so a bulk producer (a remote forager, a scanner) skips
// transferring only what hopper genuinely holds. Order is unspecified; treat
// the result as a set. Callers must bound the input size; the API edge caps it.
//
// "Known" means retrievable, not merely present as a row — the question the
// caller is really asking. A row alone is not evidence of bytes: explode writes
// rows for content it never stored, so answering from row existence made hopper
// claim artifacts it had never held, and the producer that would have supplied
// them was told not to bother. The two arms mirror how [handleFile] serves
// bytes: a top-level row from its own path on disk, a member by extraction from
// the archive that contains it.
//
// Deliberately conservative. A false "known" loses the bytes permanently; a
// false "unknown" costs one redundant upload. Only the cheap mistake is
// acceptable, so anything hopper cannot justify is reported unknown: rows with
// no path, rows already marked missing, and rows whose only tie to a parent is
// a reference edge — a dependency was never inside the package that named it,
// so there is nothing to extract it from.
func (db *DB) KnownSHA256(ctx context.Context, shas []string) ([]string, error) {
	if len(shas) == 0 {
		return nil, nil
	}
	known := make([]string, 0, len(shas))

	if db.pool != nil {
		rows, err := db.pool.Query(ctx,
			`SELECT sha256 FROM samples s WHERE s.sha256 = ANY($1)`+knownRetrievableSQL, shas)
		if err != nil {
			return nil, fmt.Errorf("hopper: known sha256: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var sha string
			if err := rows.Scan(&sha); err != nil {
				return nil, fmt.Errorf("hopper: known sha256 scan: %w", err)
			}
			known = append(known, sha)
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("hopper: known sha256 rows: %w", err)
		}
		return known, nil
	}

	// SQLite: an explicit placeholder list. The API edge bounds len(shas) well
	// under SQLite's bound-parameter limit, so no chunking is needed.
	placeholders := make([]string, len(shas))
	args := make([]any, len(shas))
	for i, sha := range shas {
		placeholders[i] = "?"
		args[i] = sha
	}
	//nolint:gosec // G202: the concatenated text is a fixed "?,?,…" placeholder list; the digests are bound parameters
	rows, err := db.lite.QueryContext(ctx,
		`SELECT sha256 FROM samples s WHERE s.sha256 IN (`+strings.Join(placeholders, ",")+`)`+knownRetrievableSQL, args...)
	if err != nil {
		return nil, fmt.Errorf("hopper: known sha256: %w", err)
	}
	defer func() { _ = rows.Close() }() //nolint:errcheck // best-effort close
	for rows.Next() {
		var sha string
		if err := rows.Scan(&sha); err != nil {
			return nil, fmt.Errorf("hopper: known sha256 scan: %w", err)
		}
		known = append(known, sha)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("hopper: known sha256 rows: %w", err)
	}
	return known, nil
}

// KVGet reads a value from the internal hopper_kv table. Returns
// ErrNotFound when the key is absent.
func (db *DB) KVGet(ctx context.Context, key string) (string, error) {
	var value string
	var err error
	if db.pool != nil {
		err = db.pool.QueryRow(ctx, `SELECT value FROM hopper_kv WHERE key = $1`, key).Scan(&value)
	} else {
		err = db.lite.QueryRowContext(ctx, `SELECT value FROM hopper_kv WHERE key = ?`, key).Scan(&value)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("hopper: kv get %q: %w", key, err)
	}
	return value, nil
}

// KVSetIfAbsent inserts (key, value) into hopper_kv only when the key is
// not yet present. Concurrent callers that lose the race observe no
// error; the next KVGet returns whichever value won. Used by bootstrap
// flows that need to converge across replicas.
func (db *DB) KVSetIfAbsent(ctx context.Context, key, value string) error {
	var err error
	if db.pool != nil {
		_, err = db.pool.Exec(ctx,
			`INSERT INTO hopper_kv (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`,
			key, value)
	} else {
		_, err = db.lite.ExecContext(ctx,
			`INSERT INTO hopper_kv (key, value) VALUES (?, ?) ON CONFLICT (key) DO NOTHING`,
			key, value)
	}
	if err != nil {
		return fmt.Errorf("hopper: kv set %q: %w", key, err)
	}
	return nil
}

// KVSet stores an operator-supplied value, replacing any previous value.
// Generated bootstrap values should use KVSetIfAbsent so concurrent starters
// converge.
func (db *DB) KVSet(ctx context.Context, key, value string) error {
	var err error
	if db.pool != nil {
		_, err = db.pool.Exec(ctx, `
			INSERT INTO hopper_kv (key, value) VALUES ($1, $2)
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, key, value)
	} else {
		_, err = db.lite.ExecContext(ctx, `
			INSERT INTO hopper_kv (key, value) VALUES (?, ?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	}
	if err != nil {
		return fmt.Errorf("hopper: kv set %q: %w", key, err)
	}
	return nil
}

// Keys and chunk size for reconcileLocationParentEdges. The done marker makes
// every boot after completion a single key read; the cursor lets a boot that
// was interrupted mid-backfill resume from where it stopped rather than
// re-scanning from the start.
const (
	locationParentBackfillDoneKey = "backfill:locations:parent:v1"
	locationParentBackfillCurKey  = "backfill:locations:parent:cursor"
	locationParentBackfillBatch   = 5000
)

// reconcileLocationParentEdges backfills sample_locations parent edges for
// archive members whose edge predates the InsertSampleBatch fan-out — the
// original one-shot table backfill ran only when sample_locations was first
// created, so members exploded in any later window where the fan-out had not
// yet shipped have a samples.parent but no edge, and would list no members
// under the locations-based read path.
//
// It is a one-time, resumable reconcile meant to run from migration. Work
// proceeds in small id-range chunks, each a single short autocommit statement,
// so even on a multi-million-row samples table it only ever takes brief
// row-level locks and never holds one long enough to block writers. ON CONFLICT
// DO NOTHING makes every chunk idempotent. A cursor records progress so an
// interrupted boot resumes; a done marker short-circuits every later call.
func (db *DB) reconcileLocationParentEdges(ctx context.Context) error {
	switch done, err := db.KVGet(ctx, locationParentBackfillDoneKey); {
	case err != nil && !errors.Is(err, ErrNotFound):
		return fmt.Errorf("hopper: backfill locations: read marker: %w", err)
	case done == "done":
		return nil
	}
	cursor := int64(0)
	if v, err := db.KVGet(ctx, locationParentBackfillCurKey); err == nil {
		if n, perr := strconv.ParseInt(v, 10, 64); perr == nil {
			cursor = n
		}
	}
	if db.pool != nil {
		return db.reconcileLocationParentEdgesPG(ctx, cursor)
	}
	return db.reconcileLocationParentEdgesSQLite(ctx, cursor)
}

// Keys and chunk size for repairReferenceParents, mirroring the location
// backfill above: a done marker so restarts are cheap no-ops, a cursor so an
// interrupted run resumes instead of restarting.
const (
	referenceParentRepairDoneKey = "repair:samples:reference-parent:v1"
	referenceParentRepairCurKey  = "repair:samples:reference-parent:cursor"
	// A window over sample_locations.id — the reference edges the repair walks,
	// not samples.id.
	referenceParentRepairBatch = 5000
)

// repairReferenceParents clears the containment columns on rows that were
// recorded as archive members but are tied to their parent only by a reference
// edge — the fetched dependencies explode used to mint before it distinguished
// the two. See [containmentColumns] for why those columns are a containment
// claim and why a reference cannot make one.
//
// The columns are insert-only under the ON CONFLICT clause (parent is not in
// its SET list), so these rows cannot heal on their own: the later upload that
// carries the artifact's real path and verdict is rejected by the clause's
// `EXCLUDED.parent = ”` guard. Left alone they stay invisible to every consumer
// that asks `parent = ”` — the bloom pool, promoter, cyclotron, and prism's
// feed — no matter how many times they are re-scanned.
//
// label is cleared with them, and safely: such a row could never have been
// curated. Promotion requires a path under a discovery tree, and hopper's triage
// refuses to relabel a row whose bytes are not on disk — a "<archive>!!<name>"
// path satisfies neither. So any label these rows carry was inherited from the
// archive that named them, and an inherited "good" is the dangerous one: left in
// place, the repair would promote a dependency nobody vouched for into the
// known-good bloom filter, and a known-good coordinate is never fetched again.
//
// Data-only: no schema change, no index rebuild, no column added. One short
// autocommit UPDATE per id window, row locks released immediately.
func (db *DB) repairReferenceParents(ctx context.Context) error {
	switch done, err := db.KVGet(ctx, referenceParentRepairDoneKey); {
	case err != nil && !errors.Is(err, ErrNotFound):
		return fmt.Errorf("hopper: repair reference parents: read marker: %w", err)
	case done == "done":
		return nil
	}
	cursor := int64(0)
	if v, err := db.KVGet(ctx, referenceParentRepairCurKey); err == nil {
		if n, perr := strconv.ParseInt(v, 10, 64); perr == nil {
			cursor = n
		}
	}
	if db.pool != nil {
		return db.repairReferenceParentsPG(ctx, cursor)
	}
	return db.repairReferenceParentsSQLite(ctx, cursor)
}

// referenceParentPredicate matches a samples row making a containment claim the
// ledger does not support: it names a parent, but no observation of it is a
// containment edge. Those are the rows explode wrote for referenced artifacts.
//
// Takes the table alias rather than hardcoding one, so a caller that needs an
// alias (the repair locks `samples s`) and one that does not (the monitor)
// share a single definition of "damaged" instead of one rewriting the other's
// SQL by string substitution.
func referenceParentPredicate(alias string) string {
	return alias + `.parent <> '' AND NOT EXISTS (
		SELECT 1 FROM sample_locations sl
		 WHERE sl.sha256 = ` + alias + `.sha256
		   AND sl.parent_sha256 <> ''
		   AND sl.rel IN ` + containmentRelsSQL + `)`
}

// ContainmentViolations counts rows whose containment columns claim more than
// the ledger supports, stopping at limit. It is the standing proof that
// [containmentColumns] is holding: zero in a healthy database, and it stays zero
// because every writer of a samples row projects through that one function.
//
// Bounded on purpose. The predicate cannot be answered from samples alone, so it
// probes the ledger per candidate row, and the candidates are every row with a
// parent — the archive members, which are most of the table. An unbounded count
// would be a heavier query than the fault it looks for. A monitor only needs to
// know whether the number is zero, so it asks for a handful and alerts on any.
//
// A non-zero result means some writer began recording references as members
// again, and the dependencies it wrote are invisible to promoter, cyclotron, and
// prism's feed until it is fixed and repairReferenceParents re-run.
func (db *DB) ContainmentViolations(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		limit = 100
	}
	q := `SELECT count(*) FROM (SELECT 1 FROM samples WHERE ` + referenceParentPredicate("samples") +
		` LIMIT $1) t`
	var n int
	var err error
	if db.pool != nil {
		err = db.pool.QueryRow(ctx, q, limit).Scan(&n)
	} else {
		err = db.lite.QueryRowContext(ctx, strings.Replace(q, "$1", "?", 1), limit).Scan(&n)
	}
	if err != nil {
		return 0, fmt.Errorf("hopper: containment violations: %w", err)
	}
	return n, nil
}

// ArchiveMember is a lightweight listing of one member of an archive: enough to
// rank and display it without loading its (potentially large) cleave/litmus
// blobs. Path is the member's location within this specific archive (from
// sample_locations), so a content-deduplicated member shows the correct path
// per containing archive. Heavy per-member data is fetched on demand by SHA via
// SamplesBySHAs.
type ArchiveMember struct {
	SHA256   string
	Path     string
	FileType string
	Score    int
	MaxCrit  int
}

// MembersByParent lists an archive's members from sample_locations — the
// authoritative archive↔member edge table, which (unlike the content-addressed
// samples.parent column) records every edge even when a member's content is
// shared across archives. It returns the top members by score (capped at limit)
// plus the total member count, joining only the light score columns so the big
// cleave/litmus blobs are never loaded here; callers fetch those on demand for
// just the members they render (see SamplesBySHAs). The parent_sha256 lookup is
// served by idx_sl_members.
func (db *DB) MembersByParent(ctx context.Context, parentSHA string, limit int) (members []ArchiveMember, total int, err error) {
	if parentSHA == "" || limit <= 0 {
		return nil, 0, nil
	}
	if db.pool != nil {
		return db.membersByParentPG(ctx, parentSHA, limit)
	}
	return db.membersByParentSQLite(ctx, parentSHA, limit)
}

// BadMembersByParent returns the full sample rows of an archive's bad-labeled
// members, resolved through the sample_locations edge so it also catches bad
// content shared across archives (which the content-addressed samples.parent
// column would miss). Callers that just need to find a dangerous member (e.g.
// promoter's bad-archive gate) should prefer this over MembersByParent: it
// filters to label='bad' in SQL, bounding memory to the bad-member count rather
// than materializing every member — and its cleave/litmus blobs — of an archive
// that may have an attacker-chosen number of entries.
func (db *DB) BadMembersByParent(ctx context.Context, parentSHA string) ([]*Sample, error) {
	if parentSHA == "" {
		return nil, nil
	}
	if db.pool != nil {
		return db.badMembersByParentPG(ctx, parentSHA)
	}
	return db.badMembersByParentSQLite(ctx, parentSHA)
}

// MembersWithSamplesByParent hydrates an archive's members: the top-`limit`
// members ranked by score (resolved through the sample_locations edge), plus
// linkedSHAs (members a container-level finding draws from, always included
// regardless of their standalone score), plus fallbackSHAs but only when the
// parent has no sample_locations edges at all (an un-backfilled archive).
// Order is unspecified; callers index the result by SHA.
//
// It runs two deterministic, index-driven queries rather than one clever join:
// topMemberSHAsByParent resolves the SHA set off the indexed sample_locations
// edge (reading only sha256), then SamplesBySHAs loads the full rows via
// `sha256 = ANY(...)`, which is always a primary-key scan. The earlier
// single-query form OR-ed these three SHA sets in the WHERE, which let the
// planner seq-scan the whole (~5M-row) samples table to find ~25 rows — the
// archive detail page's 30–60s timeout. Two indexed lookups cost one extra
// round-trip and can never degrade to a scan.
func (db *DB) MembersWithSamplesByParent(ctx context.Context, parentSHA string, limit int, linkedSHAs, fallbackSHAs []string) ([]*Sample, error) {
	if parentSHA == "" || limit <= 0 {
		return nil, nil
	}
	topn, err := db.topMemberSHAsByParent(ctx, parentSHA, limit)
	if err != nil {
		return nil, err
	}
	wanted := make([]string, 0, len(topn)+len(linkedSHAs)+len(fallbackSHAs))
	wanted = append(wanted, topn...)
	wanted = append(wanted, linkedSHAs...)
	// The envelope fallback hydrates only when the parent has no edges yet.
	if len(topn) == 0 {
		wanted = append(wanted, fallbackSHAs...)
	}
	return db.SamplesBySHAs(ctx, wanted)
}

// topMemberSHAsByParent returns up to limit member SHAs of parentSHA, ranked by
// score (then max_crit, then path). It reads only sha256 off the indexed
// sample_locations→samples edge, so no heavy cleave/litmus blob detoasts here;
// SamplesBySHAs loads those for just the wanted set.
func (db *DB) topMemberSHAsByParent(ctx context.Context, parentSHA string, limit int) ([]string, error) {
	if db.pool != nil {
		return db.topMemberSHAsByParentPG(ctx, parentSHA, limit)
	}
	return db.topMemberSHAsByParentSQLite(ctx, parentSHA, limit)
}

// ParentRef identifies one archive a child sha was extracted from, carrying just
// the fields a "found in" backlink renders. LitmusResult is the parent's raw
// verdict blob (for the classification badge); the heavy cleave_result is never
// loaded.
type ParentRef struct {
	SHA256       string
	Filename     string // parent archive's filename
	SamplePath   string // parent archive's own path (basename fallback for Filename)
	Path         string // path of the child within this parent (from sample_locations)
	Rel          string // edge type: "" contained, "fetched"/"unpacked"/"registry" (SampleLocation.Rel)
	Feed         string // parent's feed, e.g. "osimage" — lets a renderer special-case image members
	Ecosystem    string // parent's ecosystem, e.g. the OS name for an image container
	Version      string // parent's version, e.g. an OS release — the clean value, not parsed from the filename
	Package      string // parent's package id, e.g. "netbsd/amd64" (os/edition) for an image
	AnalyzedAt   *time.Time
	LitmusResult []byte // parent's raw verdict blob; cleave_result is never loaded
}

// ParentArchivesForChild returns, in a single round-trip, the archives a child
// sha appears in: each parent's identity plus the child's path within it, most
// recently recorded first and deduplicated by parent. It replaces the per-parent
// SampleBySHA256 fan-out (an N+1 that detoasted every parent's cleave_result for
// a backlink that needs none) with one light-projection join. Capped at `limit`
// parents.
func (db *DB) ParentArchivesForChild(ctx context.Context, childSHA string, limit int) ([]ParentRef, error) {
	if childSHA == "" || limit <= 0 {
		return nil, nil
	}
	if db.pool != nil {
		return db.parentArchivesForChildPG(ctx, childSHA, limit)
	}
	return db.parentArchivesForChildSQLite(ctx, childSHA, limit)
}

// SamplesBySHAs fetches full sample rows (including cleave/litmus blobs) for the
// given SHAs in a single round-trip. Pairs with MembersByParent: list members
// cheaply, then load heavy data only for the handful actually rendered. Order is
// unspecified; callers index the result by SHA.
func (db *DB) SamplesBySHAs(ctx context.Context, shas []string) ([]*Sample, error) {
	if len(shas) == 0 {
		return nil, nil
	}
	if db.pool != nil {
		return db.samplesBySHAsPG(ctx, shas)
	}
	return db.samplesBySHAsSQLite(ctx, shas)
}

// SampleParentInfo fetches only the fields needed by ExplodeArchiveMembers,
// avoiding the cost of reading the full row (especially the large cleave_result
// JSONB column which the caller already has).
func (db *DB) SampleParentInfo(ctx context.Context, sha256 string) (*Sample, error) {
	const cols = `sha256, path, label, label_source, source, feed, ecosystem, canonical_sha256, litmus_result, analyzed_at, first_analyzed_at`
	var s Sample
	var litmus []byte
	var analyzedAt, firstAnalyzedAt sql.NullTime
	scan := func(row interface{ Scan(...any) error }) error {
		return row.Scan(&s.SHA256, &s.Path, &s.Label, &s.LabelSource,
			&s.Source, &s.Feed, &s.Ecosystem, &s.CanonicalSHA256, &litmus, &analyzedAt, &firstAnalyzedAt)
	}
	var err error
	if db.pool != nil {
		err = scan(db.pool.QueryRow(ctx, `SELECT `+cols+` FROM samples WHERE sha256 = $1`, sha256))
	} else {
		err = scan(db.lite.QueryRowContext(ctx, `SELECT `+cols+` FROM samples WHERE sha256 = ?`, sha256))
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("hopper: sample parent info %s: %w", sha256, err)
	}
	s.LitmusResult = litmus
	if analyzedAt.Valid {
		s.AnalyzedAt = &analyzedAt.Time
	}
	if firstAnalyzedAt.Valid {
		s.FirstAnalyzedAt = &firstAnalyzedAt.Time
	}
	return &s, nil
}

// ErrRescanNotEligible is returned by RequestRescan when the SHA matches
// no top-level non-skipped sample OR when the sample was analyzed within
// the cooldown window. Callers should treat it as a soft user-facing
// error (HTTP 429 / 404), not a system failure.
var ErrRescanNotEligible = errors.New("hopper: sample not eligible for rescan")

// RequestRescan re-queues a previously-analyzed sample for Tier 0 work
// by setting rescan_priority = 2 so workers pick this row before draining
// the Tier 1 (unanalyzed) backlog. The cached cleave/litmus envelope is
// deliberately preserved — readers continue to see the prior analysis
// until UpdateCleaveResult replaces it atomically. Workers re-analyze
// from the file itself, not the cached envelope, so leaving it in place
// has no effect on correctness.
//
// cooldown is the minimum age of the existing analysis before another
// rescan is accepted; a row analyzed more recently returns
// ErrRescanNotEligible UNLESS the row is already pending a forced
// rescan, in which case the call is a no-op success (the original FIFO
// position is preserved). Cooldown is enforced in the same UPDATE as
// the state transition so a race between two operators can never
// double-queue the same SHA.
//
// Returns ErrRescanNotEligible when the sample is missing, is an archive
// child (parent is non-empty), is skipped (skip is non-empty), or fails
// the cooldown check while no rescan is pending. Returns nil on a
// successful re-queue.
func (db *DB) RequestRescan(ctx context.Context, sha256 string, cooldown time.Duration) error {
	if !isLowerHexSHA256(sha256) {
		return ErrRescanNotEligible
	}
	cutoff := time.Now().Add(-cooldown)
	if db.pool != nil {
		return db.writeSHA(sha256, db.requestRescanPG(ctx, sha256, cutoff))
	}
	return db.writeSHA(sha256, db.requestRescanSQLite(ctx, sha256, cutoff))
}

// StoreStats reports what StoreResult persisted, for logging and telemetry.
type StoreStats struct {
	// What this store replaced, for the renewal log. A sample that has been
	// analyzed before is being *re-analyzed*, which is supposed to be rare:
	// either the stale-traits tier deliberately re-queued it, or a producer
	// posted a verdict hopper already had. The second is waste, and the two are
	// told apart by whether the traits version actually moved — hence both
	// fields rather than a bare bool.
	//
	// Zero values mean a first analysis: PriorAnalyzedAt is the zero time and
	// PriorTraitsVersion is empty, so Renewed() is false.
	PriorAnalyzedAt time.Time

	// CreatedAt is samples.created_at, read from the same row the store already
	// reads for the members' inherited identity — so the end-to-end age of what
	// we just committed costs no extra query. Paired with ClaimJob.CreatedAt on
	// the hand-out side: hand-out age is how long work waited to be dispatched,
	// commit age is that plus the time the worker spent on it, and the gap
	// between the two panels is the fleet's own contribution to queue lag.
	//
	// Adjacent to PriorAnalyzedAt so the pointer-bearing prefix stays short
	// (fieldalignment), not because the two are related.
	CreatedAt time.Time

	PriorTraitsVersion string
	// PURLBase identifies the package in that log line, so a renewal loop can be
	// attributed to a package rather than to a bare digest. Empty for a sample
	// with no package identity.
	PURLBase string
	// PURLVersion pairs with PURLBase for cache invalidation after the write.
	PURLVersion string

	Members       int   // members extracted from the archive envelope (0 = not an archive)
	MembersStored int64 // member rows inserted or freshness-refreshed in this transaction

	// PriorMaxCrit is the max_crit the row held before this store, and
	// ParentsRequeued how many top-level archives containing the sample were
	// queued for re-analysis because this store raised it (see
	// [maxParentRequeue]). Both are zero on a first analysis.
	PriorMaxCrit    int
	ParentsRequeued int64

	// Unchanged reports a store that wrote nothing because the row already held
	// this exact analysis (see [unchangedStore]). The work still happened and
	// the claim is still finished — only the write was skipped.
	Unchanged bool
}

// maxParentRequeue bounds how many containing archives one store may queue for
// re-analysis when it raises a sample's max_crit.
//
// A verdict on an archive is a verdict on its members as they were read at the
// time, so when a member's own re-analysis finds more than that — new traits
// fire on a file that was quiet — every archive holding it is carrying a stale
// verdict. Nothing else revisits them promptly: the age-ordered rescan tier
// reaches an archive when its own analysis is old, not when a member's changed.
// So a rise queues the containing top-level archives in the repair tier
// (rescan_priority 1, FIFO behind new ingestion), in the same pass as the store.
//
// Bounded because containment fan-out is savagely skewed — p50 one parent, p99
// forty, the worst shas in millions (see idx_sl_child_parents). The bound is on
// parents READ, applied inside the subquery, so the statement is an index-only
// walk of at most this many distinct parents whatever the fan-out; a file in
// more archives than this is one whose archives the age tier has to reach.
// Only a rise triggers it, so the steady state pays nothing: no statement runs
// unless max_crit actually went up on a renewal.
const maxParentRequeue = 256

// critRose reports whether a store should requeue the archives containing the
// sample: a renewal (a prior analysis existed to be stale against) whose
// max_crit went up. A first analysis has no prior verdict to have gone stale,
// and a fall or no change leaves every containing verdict at least as severe
// as the member now warrants.
func critRose(stats *StoreStats, newCrit int) bool {
	return stats.Renewed() && newCrit > stats.PriorMaxCrit
}

// unchangedStore reports whether a store would write what the row already says,
// so the caller can return before the parent+members transaction.
//
// The analyzer version is the corpus's invalidation key: it changes exactly when
// re-analysis could learn something, which is why /v1/lookup publishes it and
// why a producer skips re-posting a verdict already at its own version. Applying
// the same key here is what makes that guard reliable rather than advisory — a
// producer cannot win the race against another producer, only the store can, and
// this is the store saying so in one indexed read instead of a multi-thousand-row
// write. Measured 2026-09-08: 80,414 such stores in 23 hours, every one of them
// paying the full transaction to change nothing.
//
// The LLM interpretation is the exception, because it is written by a different
// pass than the analysis and can arrive for a row that already holds one: an
// interpretation we do not have yet is something to learn, so it takes the slow
// path.
//
// "Could not have learned anything" is [StoreStats.Redundant] and is not spelled
// a second time here: a store that skips the write and a log line that says the
// re-analysis was pointless must agree about what pointless means, or one of
// them is wrong.
func unchangedStore(stats *StoreStats, traitsVersion string, llm []byte, llmMissing bool) bool {
	return stats.Redundant(traitsVersion) && (len(llm) == 0 || !llmMissing)
}

// Renewed reports whether this store replaced an existing analysis rather than
// recording a first one.
func (s StoreStats) Renewed() bool { return !s.PriorAnalyzedAt.IsZero() }

// Redundant reports a renewal that produced the same verdict the row already
// held, because the analyzer had not changed between the two runs. Nothing was
// learned, so nothing is written: this is what [unchangedStore] gates the fast
// path on.
func (s StoreStats) Redundant(traitsVersion string) bool {
	return s.Renewed() && s.PriorTraitsVersion != "" && s.PriorTraitsVersion == traitsVersion
}

// ResultAttribution names who produced an analysis, recorded with it on the
// sample row (samples.analyzed_by, analyzer_version, analyzer_traits) in the
// same UPDATE that stores the verdict — no extra statement, no extra round trip.
//
// It exists because the question "which worker scanned this?" had no answer on
// 2026-09-23. The workers table keeps each worker's CURRENT scanner and traits
// versions and is overwritten on every heartbeat, so once a fleet rolled forward
// there was no telling whether a miss on the sckit worm samples came from a
// stale node or from the rules. The row now says, durably, for as long as the
// verdict it describes stands: a re-analysis replaces both together, and a
// redundant one (same traits version, nothing written — see unchangedStore)
// leaves the original producer credited for the verdict it actually produced.
//
// Worker is the qualified name (name:ip) the API tracks. Version and Traits are
// what that worker last reported in its poll — self-reported, so a record of
// what it claimed to be running, which is what an investigation needs to check
// against. samples.traits_version, set alongside, remains the authoritative
// version of the rules the stored verdict was produced under (the envelope's
// own, when it carries one).
//
// Archive members are not stamped: they are written through the COPY staging
// path, and each member row already names the archive whose analysis produced
// it (samples.parent), whose own row carries the attribution.
type ResultAttribution struct {
	Worker  string
	Version string
	Traits  string
}

// StoreResult atomically persists a worker's full analysis for a sample and,
// when the sample is an archive, all of its members — parent and members commit
// together or not at all. This replaces the previous "truncate the parent now,
// recreate members later via a best-effort async pool" design, whose member
// creation could be silently lost, leaving a truncated parent with no members
// (no content, permanent data loss). Here the parent is never truncated unless
// its members land in the same transaction.
//
// The caller is responsible for running this under a context detached from the
// client request (e.g. context.WithoutCancel) so a worker disconnect or request
// timeout cannot abort a partially-applied store; the transaction itself is
// all-or-nothing regardless.
//
// If cleave could not classify the file (FileType == ""), the row is tombstoned
// with skip='unsupported' rather than deleted. The authoritative worker analysis
// is retracting a row the cheaper ingest-time classifier (postdoc iter-files)
// created, but preserving the row is what makes that safe: a non-empty skip
// drops it from the claim queue and training set (both gate on an empty skip),
// so it is no longer re-analyzed, while the row staying present lets a concurrent
// store of the same content SHA update it instead of hitting an absent-sample
// error and retrying forever. This mirrors how a worker-reported "unsupported" error is
// tombstoned, and remains the belt-and-suspenders complement to the ingest-time
// filter; a later purge-unsupported sweep reaps these.
func (db *DB) StoreResult(
	ctx context.Context, sha256 string, cleaveRaw, litmusML, llm []byte,
	parsed *CleaveParseResult, traitsVersion string, by ResultAttribution,
) (StoreStats, error) {
	var p CleaveParseResult
	if parsed != nil {
		p = *parsed
	} else {
		p = ParseCleaveResult(sha256, cleaveRaw)
	}
	if p.FileInfo.FileType == "" {
		slog.Info("tombstoning unsupported sample (cleave returned no file type)", "sha256", sha256)
		return StoreStats{}, db.SetSkip(ctx, sha256, "unsupported")
	}
	var stats StoreStats
	var err error
	if db.pool != nil {
		stats, err = db.storeResultPG(ctx, sha256, cleaveRaw, litmusML, llm, p, traitsVersion, by)
	} else {
		stats, err = db.storeResultSQLite(ctx, sha256, cleaveRaw, litmusML, llm, p, traitsVersion, by)
	}
	if stats.Unchanged {
		return stats, err
	}
	return stats, db.writeAnalysis(&Sample{
		SHA256: sha256, PURLBase: stats.PURLBase, Version: stats.PURLVersion,
	}, err)
}

// AnalysisAttribution reads back who produced sample sha256's stored verdict
// (see [ResultAttribution]). A sample never analyzed, or analyzed before the
// columns existed, reads as the zero value; an absent sample is ErrNotFound.
// One primary-key probe that touches no TOASTed column.
func (db *DB) AnalysisAttribution(ctx context.Context, sha256 string) (ResultAttribution, error) {
	const q = `SELECT analyzed_by, analyzer_version, analyzer_traits FROM samples WHERE sha256 = `
	var by ResultAttribution
	var err error
	if db.pool != nil {
		err = db.pool.QueryRow(ctx, q+`$1`, sha256).Scan(&by.Worker, &by.Version, &by.Traits)
		if errors.Is(err, pgx.ErrNoRows) {
			err = ErrNotFound
		}
	} else {
		err = db.lite.QueryRowContext(ctx, q+`?`, sha256).Scan(&by.Worker, &by.Version, &by.Traits)
		if errors.Is(err, sql.ErrNoRows) {
			err = ErrNotFound
		}
	}
	if err != nil {
		return ResultAttribution{}, fmt.Errorf("hopper: analysis attribution %s: %w", sha256, err)
	}
	return by, nil
}

// cleaveWriteBackAttribution is the analyzed_by recorded when a cleave envelope
// arrives through UpdateCleaveResult (POST /api/cleave-result) rather than from
// a claim-holding worker. That endpoint names no worker, but it does replace the
// verdict, so leaving the previous worker's name in place would credit it with
// an analysis it did not produce. A constant is the honest answer: the verdict
// came from a write-back, and the request log has the rest.
const cleaveWriteBackAttribution = "cleave-result"

// UpdateCleaveResult stores analysis output for a sample.
// Pass a pre-parsed CleaveParseResult to avoid redundant JSON parsing,
// or nil to parse the result automatically.
//
// If cleave could not classify the file (fi.FileType == ""), the row is
// deleted instead of updated: an unclassified row carries no analytical
// value and only pollutes later queries. This is the belt-and-suspenders
// complement to the ingest-time filter in postdoc iter-files.
func (db *DB) UpdateCleaveResult(ctx context.Context, sha256 string, result []byte, parsed *CleaveParseResult, traitsVersion string) error {
	var p CleaveParseResult
	if parsed != nil {
		p = *parsed
	} else {
		p = ParseCleaveResult(sha256, result)
	}
	if p.FileInfo.FileType == "" {
		return db.DeleteSample(ctx, sha256)
	}
	result = compactCleaveResultForStorage(result)
	if db.pool != nil {
		return db.writeAnalysis(db.updateCleaveResultPG(ctx, sha256, result, p.CanonicalSHA, p.FileInfo, traitsVersion))
	}
	return db.writeAnalysis(db.updateCleaveResultSQLite(ctx, sha256, result, p.CanonicalSHA, p.FileInfo, traitsVersion))
}

// UpdateLitmusResult stores the litmus classification envelope for a sample.
// The result should be the litmus response JSON without the embedded cleave field.
// litmus_score is a GENERATED column on samples and updates automatically from
// the new envelope — no separate score parameter needed.
func (db *DB) UpdateLitmusResult(ctx context.Context, sha256 string, result []byte) error {
	if db.pool != nil {
		return db.writeAnalysis(db.updateLitmusResultPG(ctx, sha256, result))
	}
	return db.writeAnalysis(db.updateLitmusResultSQLite(ctx, sha256, result))
}

// UpdateLLMResult stores the optional LLM interpretation (envelope `llm`) for a
// sample. The interpretation pass is gated, so most results carry none; an empty
// result clears the column to NULL so a rescan that drops the pass doesn't leave
// a stale interpretation behind.
func (db *DB) UpdateLLMResult(ctx context.Context, sha256 string, result []byte) error {
	if db.pool != nil {
		return db.writeSHA(sha256, db.updateLLMResultPG(ctx, sha256, result))
	}
	return db.writeSHA(sha256, db.updateLLMResultSQLite(ctx, sha256, result))
}

// MarkCyclotronAttempt stamps cyclotron_attempted_at = now() so the sample
// drops out of the FP/FN seed pool for seedReanalysisCooldown. Cyclotron calls
// this when it first commits to working on a sample (initial status seed) so a
// sample that resists remediation can't tight-loop through the seed queue.
func (db *DB) MarkCyclotronAttempt(ctx context.Context, sha256 string) error {
	if db.pool != nil {
		_, err := db.pool.Exec(ctx,
			`UPDATE samples SET cyclotron_attempted_at = now() WHERE sha256 = $1`, sha256)
		return db.writeSHA(sha256, err)
	}
	_, err := db.lite.ExecContext(ctx,
		`UPDATE samples SET cyclotron_attempted_at = ? WHERE sha256 = ?`,
		time.Now().UTC().Format(time.RFC3339Nano), sha256)
	return db.writeSHA(sha256, err)
}

// Reclassify changes a sample's label. A conviction (label bad) also queues the
// package's stale sibling artifacts for re-analysis; see QueueSiblingRescans.
func (db *DB) Reclassify(ctx context.Context, sha256, label, source string) error {
	label = CanonicalLabel(label)
	var err error
	if db.pool != nil {
		err = db.writeSHA(sha256, db.reclassifyPG(ctx, sha256, label, source))
	} else {
		err = db.writeSHA(sha256, db.reclassifySQLite(ctx, sha256, label, source))
	}
	if err == nil && label == labelBad {
		db.rescanSiblingsOfConvicted(ctx, sha256)
	}
	return err
}

// maxSiblingRescan bounds how many sibling artifacts one conviction queues.
//
// A package with one convicted release is a package whose other releases are
// suspects: the 2026-09-23 sckit worm shipped three malicious versions of one
// npm plugin, and whoever compromised one release of a package has usually
// been publishing more than one. The siblings already in the corpus were
// judged "unknown" under whatever rules were current when they arrived — often
// older rules, and without the knowledge that the package is compromised — so
// a conviction is exactly when their verdicts are worth re-deriving.
//
// Bounded because a purl_base can be enormous (a popular package accumulates
// every release and every build of each), and a conviction must not turn into
// a bulk rescan of it. The newest siblings are taken first: a live compromise
// is in the releases around the one convicted, and a bound should be spent
// there rather than on a release from years ago.
const maxSiblingRescan = 64

// QueueSiblingRescans queues, in the repair tier, the other artifacts of the
// convicted sample's package (same purl_base: other releases, and other files
// of the same release — an sdist beside a convicted wheel) that are still
// labelled unknown and whose analysis is older than the conviction's evidence:
// analyzed no later than the convicted sample, under a different (or unknown)
// traits version. At most maxSiblingRescan, newest first; rows already queued
// at either priority are left alone, so an interactive request is never
// demoted. Returns the number queued.
//
// One set-based statement per conviction, driven by idx_samples_purl_base; a
// sample with no purl_base has no siblings and costs a primary-key probe. (On
// Postgres the join order has to be pinned for that to hold; see
// queueSiblingRescansSQLPG.)
func (db *DB) QueueSiblingRescans(ctx context.Context, sha256 string) (int64, error) {
	var shas []string
	var err error
	if db.pool != nil {
		shas, err = db.queueSiblingRescansPG(ctx, sha256)
	} else {
		shas, err = db.queueSiblingRescansSQLite(ctx, sha256)
	}
	if err != nil {
		return 0, err
	}
	db.forgetSHAs(shas)
	return int64(len(shas)), nil
}

// rescanSiblingsOfConvicted is QueueSiblingRescans for the label-writing paths:
// best-effort, after the conviction itself has committed. The label is the
// decision and must not fail because a follow-up did; a missed sibling rescan
// leaves those rows exactly as they were, for the age tier to reach.
func (db *DB) rescanSiblingsOfConvicted(ctx context.Context, sha256 string) {
	n, err := db.QueueSiblingRescans(ctx, sha256)
	if err != nil {
		slog.WarnContext(ctx, "sibling rescan after conviction failed", "sha256", sha256, "error", err)
		return
	}
	if n > 0 {
		slog.InfoContext(ctx, "conviction queued sibling artifacts for rescan", "sha256", sha256, "queued", n)
	}
}

// CascadeLabel relabels an archive (sha256) to label/source and propagates the
// verdict to its members, returning the number of members changed. Membership
// is resolved through sample_locations (the same source of truth as
// [DB.BadMembersByParent]); labels live on the content hash, so a member shared
// by other archives shares this label globally — hence the asymmetry below.
//
// Promote (label == "good"): every member still unlabeled (unknown) follows the
// parent to good, and any member this same parent previously cascade-demoted is
// reverted to good. Members independently labeled bad are left untouched so a
// clean archive cannot whitewash content that is malicious elsewhere.
//
// Demote (label == "bad"): only unlabeled members carrying real suspicion
// (score >= [CascadeDemoteScore]) follow the parent to bad, tagged with
// [cascadeSource] so the demotion is reversible. Members already labeled good or
// bad are left untouched.
//
// Any other label updates only the parent. Each member transition is recorded
// in label_events within the same transaction as the change.
func (db *DB) CascadeLabel(ctx context.Context, sha256, label, source string) (int, error) {
	var n int
	var err error
	if db.pool != nil {
		n, err = db.cascadeLabelPG(ctx, sha256, label, source)
	} else {
		n, err = db.cascadeLabelSQLite(ctx, sha256, label, source)
	}
	if err == nil {
		db.flushLookups()
		if label == labelBad {
			db.rescanSiblingsOfConvicted(ctx, sha256)
		}
	}
	return n, err
}

// CascadeBackfillStats reports the outcome of [DB.CascadeBackfill].
type CascadeBackfillStats struct {
	BadArchives     int // bad archives with members that were processed
	GoodArchives    int // good archives with members that were processed
	MembersDemoted  int // members the bad pass demoted (or would, in dry-run)
	MembersPromoted int // members the good pass promoted or reverted to good
}

// record folds one processed archive's member count into the stats, keyed by
// the archive's label.
func (s *CascadeBackfillStats) record(label string, members int) {
	switch label {
	case labelBad:
		s.BadArchives++
		s.MembersDemoted += members
	case labelGood:
		s.GoodArchives++
		s.MembersPromoted += members
	}
}

// CascadeBackfillPending reports whether any good/bad top-level archive still
// holds an 'unknown' member — i.e. whether [DB.CascadeBackfill] has work to do.
// It is an index-assisted probe so the common "nothing to do" case is cheap.
func (db *DB) CascadeBackfillPending(ctx context.Context) (bool, error) {
	if db.pool != nil {
		return db.cascadeBackfillPendingPG(ctx)
	}
	return db.cascadeBackfillPendingSQLite(ctx)
}

// CascadeBackfill re-applies the member cascade to every already-labeled archive
// so children labeled before [DB.CascadeLabel] existed are brought into
// agreement: bad archives are processed before good ones (precedence
// bad > good > unknown), each in its own transaction. dryRun counts the members
// that would change without writing. It is idempotent and safe to re-run.
func (db *DB) CascadeBackfill(ctx context.Context, dryRun bool) (CascadeBackfillStats, error) {
	var stats CascadeBackfillStats
	var err error
	if db.pool != nil {
		stats, err = db.cascadeBackfillPG(ctx, dryRun)
	} else {
		stats, err = db.cascadeBackfillSQLite(ctx, dryRun)
	}
	if err == nil && !dryRun {
		db.flushLookups()
	}
	return stats, err
}

// Unanalyzed returns up to limit samples lacking a cleave result.
func (db *DB) Unanalyzed(ctx context.Context, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.unanalyzedPG(ctx, limit)
	}
	return db.unanalyzedSQLite(ctx, limit)
}

// ReconcileStats summarizes one reconciliation pass.
type ReconcileStats struct {
	ObservedLocations int64 // staged paths newly added to the active location ledger
	Relabeled         int64 // top-level samples whose pool label/skip changed
	MarkedMissing     int64 // standalone files gone from disk
	MarkedUnsupported int64 // standalone files present but not enumerated
	CascadedMissing   int64 // archive members orphaned by a missing parent
	Revived           int64 // members whose containing archive reappeared
}

// relabelSkipChange is one relabel that also moved the sample's skip state,
// held until the relabel transaction commits so a batch the breaker rejects is
// never announced as though it happened.
type relabelSkipChange struct {
	sha, fromLabel, toLabel, fromSkip, toSkip string
}

// logRelabelSkipChange emits one Info line for a reconcile relabel that changed a
// sample's skip — the cases worth surfacing per file: a previously missing or
// unsupported sample revived by reappearing in a pool, or a sample newly in
// conflict (asserted in both good/ and bad/ at once). Plain bad<->good moves that
// leave skip unchanged are covered by the aggregate relabel count, not logged
// individually.
func logRelabelSkipChange(sha, fromLabel, toLabel, fromSkip, toSkip string) {
	switch {
	case toSkip == "" && (fromSkip == "missing" || fromSkip == "unsupported"):
		slog.Info("reconcile relabel revived sample (re-observed in pool)",
			"sha256", sha, "from_skip", fromSkip, "label", toLabel)
	case toSkip == "conflict":
		slog.Info("reconcile relabel marked conflict (in both pools)",
			"sha256", sha, "from_label", fromLabel, "from_skip", fromSkip)
	default:
		slog.Info("reconcile relabel changed skip",
			"sha256", sha, "from_label", fromLabel, "to_label", toLabel,
			"from_skip", fromSkip, "to_skip", toSkip)
	}
}

const (
	// minGuardedPopulation is the population below which the reconcile breakers
	// do not apply. A corpus of a dozen files legitimately turns over wholesale;
	// percentages only mean something once there is a body to take them of.
	minGuardedPopulation = 100
	// maxChangePercent is the share of the active top-level population a single
	// reconcile may mark missing, or relabel out of its pool, before it is
	// treated as evidence of a bad walk rather than a changed corpus.
	maxChangePercent int64 = 15
)

// changeGuardLimit is the most rows one reconcile step may change out of a
// population of n. Populations below minGuardedPopulation are unguarded, which
// it expresses as "no limit" so callers stay a single comparison.
func changeGuardLimit(n int64) int64 {
	if n < minGuardedPopulation {
		return math.MaxInt64
	}
	return n * maxChangePercent / 100
}

// eligibleStandaloneRoots counts the active top-level samples in each pool root
// ("bad", "good", "pending", …). The sum is the population both reconcile
// breakers measure against.
func (db *DB) eligibleStandaloneRoots(ctx context.Context) (map[string]int64, error) {
	if db.pool != nil {
		return db.eligibleStandaloneRootsPG(ctx)
	}
	return db.eligibleStandaloneRootsSQLite(ctx)
}

// relabelFromPools applies step 2 of the reconcile, refusing the whole batch if
// it would move more than maxChanged samples to a different label. The count is
// only known after the work is done, so the guard runs inside the transaction
// and rolls back.
//
// Only label changes are counted, not every relabelled row. The other thing
// this step does is revive a sample that was marked missing and has now been
// seen in a pool again, and a revive cannot be the damage the breaker is for:
// it needs positive evidence that the file is present, it only ever moves a
// record toward "here", and the rows it touches are by definition outside the
// active population the limit is a share of. Mass mislabelling — a pool
// remounted under another name, one pool shadowing another — is what shows up
// as labels changing, and that is what gets stopped.
func (db *DB) relabelFromPools(ctx context.Context, maxChanged int64) (int64, error) {
	if db.pool != nil {
		return db.relabelFromPoolsPG(ctx, maxChanged)
	}
	return db.relabelFromPoolsSQLite(ctx, maxChanged)
}

// ReconcilePools makes samples.label/skip authoritative against the current
// state of the good/ and bad/ pool directories. It runs at the end of a full
// walk and reconciles the derived label/skip cache to the truth — correcting
// the monotonic, one-observation-at-a-time approximation the insert-time upsert
// can only build mid-walk — using sample_locations as the source of truth for
// presence and containment.
//
// It does five things, in order:
//  1. Learns newly observed standalone paths, including same-inode renames that
//     the hash cache can identify without another sample upsert.
//  2. Relabels top-level samples from the pools they currently live in: a file
//     moved bad→good is demoted to good, good→bad is promoted to bad, and a file
//     asserted in both pools at once resolves to bad with skip='conflict'.
//  3. Marks standalone files not seen this walk as skip='missing' (gone) or
//     'unsupported' (present on disk but not enumerated).
//  4. Cascades skip='missing' to archive members orphaned by a missing parent —
//     unless the member is still reachable through another live archive (the
//     supply-chain case: a benign file shared with a present package survives).
//  5. Revives members whose containing archive reappeared.
//
// Presence is read from walk_staging, which the caller fills (StartWalkStaging
// then StageLocations) with every standalone file seen this walk. diskPath maps
// a stored path to a local filesystem path so a stale standalone file can be
// classified missing vs unsupported. Every transition is recorded in
// label_events in the same transaction as the change.
//
// Nothing here is bounded by a clock. A pass abandoned part-way has done no
// useful work — every marking step is all-or-nothing by design — so a deadline
// only guarantees the reconcile never lands, which is what left a renamed pool
// unhealed for six days. What is bounded instead is blast radius: a walk that
// enumerated too little must not be allowed to rewrite the corpus. Aggregate
// and per-pool rates above maxChangePercent abort before any write, for both
// kinds of damage a bad walk does — samples marked missing (step 3) and samples
// relabelled out of their pool (step 2).
//
// markMissing=false (the --dataset-incomplete deployment) runs step 1 only: the
// data root deliberately holds just part of the corpus, so a locally-absent file
// is "not on this host", not "gone from the corpus". Steps 2–4 — which would mark
// it skip='missing'/'unsupported' and cascade that to archive members — are
// suppressed so those records stay trainable and the marking never replicates to
// the primary. Relabel still applies pool moves among the locally-present files.
func (db *DB) ReconcilePools(ctx context.Context, diskPath func(string) string, markMissing bool) (ReconcileStats, error) {
	var stats ReconcileStats
	var err error

	// The active top-level population, counted once per pass and by pool root.
	// Both breakers divide by it, and it is the most expensive read here — the
	// stale scan used to repeat the same count for itself.
	eligibleByRoot, err := db.eligibleStandaloneRoots(ctx)
	if err != nil {
		return stats, fmt.Errorf("hopper: reconcile root counts: %w", err)
	}
	var eligible int64
	for _, n := range eligibleByRoot {
		eligible += n
	}

	// 1. Merge every newly observed standalone path into the active location
	//    ledger. This is what makes a same-inode rename or an additional hardlink
	//    visible even when the hash cache proves the bytes were already inserted.
	if db.pool != nil {
		stats.ObservedLocations, err = db.observeStagedLocationsPG(ctx)
	} else {
		stats.ObservedLocations, err = db.observeStagedLocationsSQLite(ctx)
	}
	if err != nil {
		return stats, fmt.Errorf("hopper: reconcile observe locations: %w", err)
	}
	if stats.ObservedLocations > 0 {
		// Warn, not Info: production logs at warn, and this one line per walk is
		// the only record of when a walk added locations in bulk. Without it the
		// 2026-11-01 pass that added 65,558 stale incoming/ rows left no trace.
		slog.Warn("reconcile learned sample locations", "count", stats.ObservedLocations)
	}

	// 2. Relabel top-level, non-marker samples from the pools their standalone
	//    copies live in this walk (demote bad→good, promote good→bad, both→conflict).
	//    Guarded like the missing marking below: a walk that saw one pool and not
	//    another would otherwise relabel the whole corpus into the pool it did see.
	stats.Relabeled, err = db.relabelFromPools(ctx, changeGuardLimit(eligible))
	if err != nil {
		return stats, fmt.Errorf("hopper: reconcile relabel: %w", err)
	}

	if !markMissing {
		// Dataset-incomplete: local disk is not authoritative for presence, so
		// stop after relabel — skip the stale-scan, missing/unsupported marking,
		// and archive-member cascade (steps 2–4).
		slog.Info("reconcile: missing-marking suppressed (dataset-incomplete)",
			"relabeled", stats.Relabeled)
		db.flushLookups()
		return stats, nil
	}

	// 3. Find top-level samples (skip empty or 'conflict') not seen this walk,
	//    with aggregate and per-pool guards checked before any missing write.
	var stale []SampleLocationKey
	if db.pool != nil {
		stale, err = db.staleStandaloneSamplesPG(ctx)
	} else {
		stale, err = db.staleStandaloneSamplesSQLite(ctx)
	}
	if err != nil {
		return stats, fmt.Errorf("hopper: reconcile stale scan: %w", err)
	}
	if limit := changeGuardLimit(eligible); int64(len(stale)) > limit {
		return stats, fmt.Errorf(
			"hopper: reconcile: refusing to mark %d of %d standalone samples missing"+
				" (>%d%%); this likely indicates an incomplete walk or storage failure",
			len(stale), eligible, maxChangePercent,
		)
	}
	staleByRoot := make(map[string]int64)
	for _, s := range stale {
		staleByRoot[samplePathRoot(s.Path)]++
	}
	for root, missing := range staleByRoot {
		total := eligibleByRoot[root]
		if missing > changeGuardLimit(total) {
			return stats, fmt.Errorf(
				"hopper: reconcile: refusing to mark %d of %d %q pool samples missing"+
					" (>%d%%); this likely indicates an incomplete pool walk or missing mount",
				missing, total, root, maxChangePercent)
		}
	}

	// 4. Classify each stale standalone file: gone → missing, present → unsupported.
	for _, s := range stale {
		skip := "unsupported" // present on disk but not enumerated by iter-files
		if _, statErr := os.Stat(diskPath(s.Path)); statErr != nil {
			skip = "missing" // gone from disk
		}
		var changed bool
		if db.pool != nil {
			changed, err = db.setSkipWithEventPG(ctx, s.SHA256, skip, skip)
		} else {
			changed, err = db.setSkipWithEventSQLite(ctx, s.SHA256, skip, skip)
		}
		if err != nil {
			return stats, fmt.Errorf("hopper: reconcile mark %s: %w", skip, err)
		}
		if !changed {
			continue
		}
		slog.Info("marking stale sample", "sha256", s.SHA256, "path", s.Path, "skip", skip)
		if skip == "missing" {
			stats.MarkedMissing++
		} else {
			stats.MarkedUnsupported++
		}
	}

	// 4. Cascade missing to members orphaned by a missing parent (shared-archive
	//    veto applies), and revive members whose archive reappeared.
	if db.pool != nil {
		stats.CascadedMissing, stats.Revived, err = db.cascadeMembersPG(ctx)
	} else {
		stats.CascadedMissing, stats.Revived, err = db.cascadeMembersSQLite(ctx)
	}
	if err != nil {
		return stats, fmt.Errorf("hopper: reconcile cascade: %w", err)
	}
	db.flushLookups()
	return stats, nil
}

func samplePathRoot(path string) string {
	path = strings.TrimPrefix(filepath.ToSlash(path), "/")
	root, _, _ := strings.Cut(path, "/")
	return root
}

// Pull-based work scheduling.

// ClaimJob is a work item returned to a litmus worker.
type ClaimJob struct {
	// CreatedAt is samples.created_at: when hopper's row for this sample was
	// inserted, i.e. when the work entered the queue. Selected by every tier
	// query so the hand-out age metric can say how deep in the backlog a claim
	// came from — the difference between "we are current" and "we are handing
	// out week-old work" is invisible in queue depth alone, because depth and
	// throughput can both hold steady while age climbs.
	//
	// Not created_at's cousin fetched_at: that is when the collector fetched
	// the artifact, which for a hopper-load backfill walk predates the row by
	// however long the corpus sat on disk. Queue lag is measured from the
	// moment hopper knew about the sample, which is created_at.
	//
	// Server-side only — workers have no use for it, and putting it on the wire
	// would be a compatibility surface for nothing. First in the struct only to
	// keep the pointer-bearing prefix short (fieldalignment).
	CreatedAt time.Time `json:"-"`

	SHA256   string `json:"sha256"`
	Path     string `json:"path"`
	FileType string `json:"file_type"`

	// Tier names the claim tier this job was drawn from ("unanalyzed",
	// "rescan_age", "sighted", …). Stamped by the API server's claimJobs, not
	// by the tier queries. It separates backlog from deliberate rescans in the
	// hand-out age histogram: a stale-traits job is by definition an old row,
	// and averaged in with fresh work it would make the backlog look
	// permanently months behind.
	//
	// On the wire since 2026-09-08, because the worker needs it. Hopper spends a
	// whole priority ladder deciding a sighted sample goes first, and the worker
	// then re-sorts everything it was handed by shortest-job-first. With the
	// tier withheld, that discarded the priority one step before it mattered:
	// a 12.4 MB sighted tarball sorts last under SJF and waited out the 900s
	// anti-starvation bound instead of starting immediately. Cheap to send, and
	// a worker that does not understand the field simply ignores it.
	Tier string `json:"tier,omitempty"`

	SizeBytes int64 `json:"size_bytes"`

	// HasProvenance reports whether hopper holds a provenance sidecar for this
	// sample, so the worker fetches /v1/files/{sha256}/provenance for its registry
	// record only when there is one — avoiding a wasted round-trip on the
	// majority of samples that carry none. Stamped per claim batch, not selected
	// by each tier query. Omitted from the wire when false.
	HasProvenance bool `json:"has_provenance,omitempty"`

	// HasLLMInput reports, on a job of tier "missing_llm", that hopper holds
	// the input a worker's LLM pass needs for this sample, uploaded by the
	// worker that scanned it without one: fetch it from
	// /v1/files/{sha256}/llm-input and run the LLM pass alone instead of the
	// whole analysis. Stamped by the queue's read of that tier only; false on
	// every other tier. Omitted from the wire when false.
	HasLLMInput bool `json:"has_llm_input,omitempty"`
}

// Worker is a litmus worker's latest heartbeat data.
type Worker struct {
	LastSeen time.Time `json:"last_seen"`
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	Traits   string    `json:"traits"`
	Analyzed int64     `json:"analyzed"`
	Errors   int64     `json:"errors"`
	Slots    int       `json:"slots"`
}

// WorkerClaim describes one in-flight job claim, used by the dashboard to
// show what each worker is currently working on.
type WorkerClaim struct {
	ClaimedAt time.Time
	Worker    string
	Path      string
}

// NewestAnalyzedAt returns the most recent analyzed_at timestamp, or zero if none.
func (db *DB) NewestAnalyzedAt(ctx context.Context) (time.Time, error) {
	if db.pool != nil {
		return db.newestAnalyzedAtPG(ctx)
	}
	return db.newestAnalyzedAtSQLite(ctx)
}

// UnanalyzedCandidates returns up to limit Tier 1 jobs (samples that have
// never been analyzed). Claim ownership lives in memory in the API server —
// this is a pure SELECT.
func (db *DB) UnanalyzedCandidates(ctx context.Context, hopperStart time.Time, limit int) ([]ClaimJob, error) {
	if db.pool != nil {
		return db.unanalyzedCandidatesPG(ctx, hopperStart, limit)
	}
	return db.unanalyzedCandidatesSQLite(ctx, hopperStart, limit)
}

// SightedCandidates returns up to limit pending samples an external threat feed
// has already cited (samples.corroborated). Drained ahead of the unanalyzed
// backlog: a file the outside world has already called malicious should not wait
// for its sha256 prefix to come up in Tier 1's random-pivot rotation.
//
// Pure SELECT; claim ownership lives in the API server's in-memory tracker.
func (db *DB) SightedCandidates(ctx context.Context, hopperStart time.Time, limit int) ([]ClaimJob, error) {
	if db.pool != nil {
		return db.sightedCandidatesPG(ctx, hopperStart, limit)
	}
	return db.sightedCandidatesSQLite(ctx, hopperStart, limit)
}

// BigArchiveCandidates returns up to limit unanalyzed samples larger than
// minBytes (multi-GB ISOs and the like). Offered to capable workers ahead of
// the random-pivot backlog: big archives are rare and large, so one seldom
// falls inside a busy worker's small poll window — without a dedicated lookup it
// would be claimed almost only by large startup polls and could sit unscanned
// while ordinary work streams past. Largest first. Pure SELECT; claim ownership
// lives in the API server's in-memory tracker.
func (db *DB) BigArchiveCandidates(ctx context.Context, minBytes int64, hopperStart time.Time, limit int) ([]ClaimJob, error) {
	if db.pool != nil {
		return db.bigArchiveCandidatesPG(ctx, minBytes, hopperStart, limit)
	}
	return db.bigArchiveCandidatesSQLite(ctx, minBytes, hopperStart, limit)
}

// ForcedRescanCandidates returns up to limit Tier 0 jobs: samples an operator
// explicitly re-queued via RequestRescan (rescan_priority = 2). Workers drain
// this before Tier 1 (unanalyzed) so a user-requested rescan jumps the queue
// regardless of how big the backlog is. Ordered by rescan_requested_at
// ascending (oldest request first) for FIFO fairness across operators.
//
// Samples that failed analysis since hopperStart are held back, the same way
// Tier 1 and the big-archive tier hold them back. Without that guard a sample
// that cannot be analyzed would sit at the head of this FIFO and be re-offered
// on every poll — and because Tier 0 drains first, it would starve every other
// forced rescan behind it.
func (db *DB) ForcedRescanCandidates(ctx context.Context, hopperStart time.Time, limit int) ([]ClaimJob, error) {
	if db.pool != nil {
		return db.forcedRescanCandidatesPG(ctx, hopperStart, limit)
	}
	return db.forcedRescanCandidatesSQLite(ctx, hopperStart, limit)
}

// RepairCandidates returns up to limit jobs flagged for re-analysis via the
// rescan column. Drained by Tier 1b — AFTER the unanalyzed backlog — so bulk
// background repair (e.g. archives left memberless by the old async explosion)
// never starves freshly-ingested archives. Worst (highest score) first. The
// flag is set by QueueMissingMembersForRepair / QueueRescan and cleared by
// StoreResult once fresh analysis lands.
func (db *DB) RepairCandidates(ctx context.Context, limit int) ([]ClaimJob, error) {
	if db.pool != nil {
		return db.repairCandidatesPG(ctx, limit)
	}
	return db.repairCandidatesSQLite(ctx, limit)
}

// QueueRescan flags the given SHAs for re-analysis in the repair tier
// (rescan_priority 1). Only top-level, non-skipped samples are touched, and a
// sample already queued at a higher priority is left alone. Returns the number
// flagged. This is the CLI/operator entry point for rescanning files behind new
// work.
func (db *DB) QueueRescan(ctx context.Context, shas []string) (int64, error) {
	if len(shas) == 0 {
		return 0, nil
	}
	var n int64
	var err error
	if db.pool != nil {
		n, err = db.queueRescanPG(ctx, shas)
	} else {
		n, err = db.queueRescanSQLite(ctx, shas)
	}
	if err == nil && n > 0 {
		db.forgetSHAs(shas)
	}
	return n, err
}

// QueueMissingMembersForRepair flags every top-level archive whose stored
// cleave_result was truncated (members factored out) but which has no member
// rows — the data-loss state the former async explosion could leave behind. The
// detecting NOT EXISTS scan runs once here, not per claim poll; thereafter Tier
// 1b drains the cheap rescan flag. Returns the number flagged.
func (db *DB) QueueMissingMembersForRepair(ctx context.Context) (int64, error) {
	var n int64
	var err error
	if db.pool != nil {
		n, err = db.queueMissingMembersForRepairPG(ctx)
	} else {
		n, err = db.queueMissingMembersForRepairSQLite(ctx)
	}
	if err == nil && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// QueueMissingLitmusForRepair flags every top-level sample holding a cleave
// verdict but no litmus (ml) envelope, so the repair tier re-analyzes it.
//
// These rows are invisible to the claim ladder without it. Every tier that
// hands out first-time work keys on cleave_result IS NULL, which they fail, and
// no tier keys on litmus_result at all — so a row that lost its ml section is
// not "queued", it is unreachable, and stays that way indefinitely. Measured on
// production 2026-09-13: 170,991 such rows, the oldest ~70 days, with none from
// the current day (so an accumulated residue, not an active leak).
//
// Flagging is deliberately manual rather than automatic on a timer. The repair
// tier is FIFO by request time, so a sweep that re-flagged rows each time it
// ran would keep re-dating the same backlog and starve whatever was queued
// behind it; and if the underlying cause is still live, a re-analysis
// reproduces the same empty ml and the row comes straight back. Run it, watch
// the depth fall, and investigate if it does not.
//
// Returns the number flagged. Rows already queued at any priority are left
// alone, so it is safe to re-run.
func (db *DB) QueueMissingLitmusForRepair(ctx context.Context) (int64, error) {
	var n int64
	var err error
	if db.pool != nil {
		n, err = db.queueMissingLitmusForRepairPG(ctx)
	} else {
		n, err = db.queueMissingLitmusForRepairSQLite(ctx)
	}
	if err == nil && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// SampleAnalyzed reports whether a sample with the given SHA-256 exists
// in the DB and, if so, whether its cleave_result is populated. Used by
// prism's SSE wait endpoint for sub-100ms upload→render notification: a
// tight poll loop that fetches the full sample row would pull megabytes
// of cleave_result on every tick.
func (db *DB) SampleAnalyzed(ctx context.Context, sha256 string) (exists, analyzed bool, err error) {
	if db.pool != nil {
		return db.sampleAnalyzedPG(ctx, sha256)
	}
	return db.sampleAnalyzedSQLite(ctx, sha256)
}

// UploadCandidates returns up to limit interactive-upload jobs: samples
// posted by a user through prism's /upload (Source="upload") that haven't
// been analyzed yet. Drained ahead of every other tier so the user sees
// their result as fast as possible. Ordered by id ASC (insertion order)
// for FIFO fairness — uploads are rare enough that the existing
// idx_samples_claimable partial index covers this scan cheaply.
func (db *DB) UploadCandidates(ctx context.Context, limit int) ([]ClaimJob, error) {
	if db.pool != nil {
		return db.uploadCandidatesPG(ctx, limit)
	}
	return db.uploadCandidatesSQLite(ctx, limit)
}

// ForceRescanCandidates returns up to limit Tier 2 jobs: previously analyzed
// samples under the named path prefixes whose analysis predates hopperStart.
func (db *DB) ForceRescanCandidates(ctx context.Context, hopperStart time.Time, prefixes []string, limit int) ([]ClaimJob, error) {
	if db.pool != nil {
		return db.forceRescanCandidatesPG(ctx, hopperStart, prefixes, limit)
	}
	return db.forceRescanCandidatesSQLite(ctx, hopperStart, prefixes, limit)
}

// RescanAgeCandidates returns up to limit Tier 3 jobs: servable samples whose
// last analysis is older than rescanAge, oldest first.
//
// It takes no traits version. The predecessor did, and that parameter was a
// kill switch: empty meant "return nothing", and hopper derives the version
// from the litmus binary, so a deployment without one disabled the whole tier
// silently. See rescanAgeCandidatesPG for the measurements.
func (db *DB) RescanAgeCandidates(
	ctx context.Context, rescanAge time.Duration,
	hopperStart time.Time, limit int,
) ([]ClaimJob, error) {
	if db.pool != nil {
		return db.rescanAgeCandidatesPG(ctx, rescanAge, hopperStart, limit)
	}
	return db.rescanAgeCandidatesSQLite(ctx, rescanAge, hopperStart, limit)
}

// MissingLLMCandidates returns up to limit samples that fired at a real level
// but hold no LLM interpretation, newest first. See missingLLMCandidatesPG for
// why "fired" is `lvl IS NOT NULL AND lvl <> -1`, and for why a re-analysis that
// produces no rationale is an ordinary outcome rather than a failure.
func (db *DB) MissingLLMCandidates(ctx context.Context, hopperStart time.Time, limit int) ([]ClaimJob, error) {
	if db.pool != nil {
		return db.missingLLMCandidatesPG(ctx, hopperStart, limit)
	}
	return db.missingLLMCandidatesSQLite(ctx, hopperStart, limit)
}

// MarkLLMAttempt records that these samples have been handed out for an
// interpret pass. This is what holds [DB.MissingLLMCandidates] to one attempt
// per sample: the scanner decides which samples warrant a rationale, so a row it
// declines is asked once and then left alone rather than re-offered forever.
func (db *DB) MarkLLMAttempt(ctx context.Context, shas []string) error {
	if len(shas) == 0 {
		return nil
	}
	if db.pool != nil {
		return db.markLLMAttemptPG(ctx, shas)
	}
	return db.markLLMAttemptSQLite(ctx, shas)
}

// UpsertWorker records a worker heartbeat for dashboard display.
func (db *DB) UpsertWorker(ctx context.Context, w Worker) error {
	if db.pool != nil {
		return db.upsertWorkerPG(ctx, w)
	}
	return db.upsertWorkerSQLite(ctx, w)
}

// ActiveWorkers returns workers seen within the given duration.
func (db *DB) ActiveWorkers(ctx context.Context, since time.Duration) ([]Worker, error) {
	if db.pool != nil {
		return db.activeWorkersPG(ctx, since)
	}
	return db.activeWorkersSQLite(ctx, since)
}

// SamplesByLabel returns up to limit samples with the given label, ordered by id.
func (db *DB) SamplesByLabel(ctx context.Context, label string, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.samplesByLabelPG(ctx, label, limit)
	}
	return db.samplesByLabelSQLite(ctx, label, limit)
}

// CountByLabel returns sample counts grouped by label.
func (db *DB) CountByLabel(ctx context.Context) (map[string]int, error) {
	if db.pool != nil {
		return db.countByLabelPG(ctx)
	}
	return db.countByLabelSQLite(ctx)
}

// SetNote sets an operational annotation on a sample (e.g. error message).
// Pass "" to clear.
func (db *DB) SetNote(ctx context.Context, sha256, note string) error {
	if db.pool != nil {
		return db.writeSHA(sha256, db.setNotePG(ctx, sha256, note))
	}
	return db.writeSHA(sha256, db.setNoteSQLite(ctx, sha256, note))
}

// SetStatus updates the pipeline status and updated_at timestamp.
// Clears note on status change (assumes success).
func (db *DB) SetStatus(ctx context.Context, sha256, status string) error {
	if db.pool != nil {
		return db.writeSHA(sha256, db.setStatusPG(ctx, sha256, status))
	}
	return db.writeSHA(sha256, db.setStatusSQLite(ctx, sha256, status))
}

// SamplesInPipelineStage returns up to limit samples currently parked in the
// given cyclotron pipeline status (e.g. "bad-review", "good-analyzed"), ordered
// by impact: highest litmus_score first, then cleave score, then oldest update.
func (db *DB) SamplesInPipelineStage(ctx context.Context, status string, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.samplesInPipelineStagePG(ctx, status, limit)
	}
	return db.samplesInPipelineStageSQLite(ctx, status, limit)
}

// SamplesInPipelineStageLight is like SamplesInPipelineStage but omits
// CleaveResult and LitmusResult to reduce memory usage when only metadata is needed.
func (db *DB) SamplesInPipelineStageLight(ctx context.Context, status string, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.samplesInPipelineStageLightPG(ctx, status, limit)
	}
	return db.samplesInPipelineStageLightSQLite(ctx, status, limit)
}

// FalsePositives returns analyzed top-level good-labeled samples that trigger detection
// (max_crit >= 5 OR suspicious_count >= 2). These are candidates for
// false-positive resolution.
// Only returns samples with empty status (not yet claimed by a pipeline).
func (db *DB) FalsePositives(ctx context.Context, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.falsePositivesPG(ctx, limit)
	}
	return db.falsePositivesSQLite(ctx, limit)
}

// TruePositives returns analyzed bad-labeled samples with score >= threshold.
// These are known-bad files that cleave also scores as bad.
// Only returns samples with empty status and no training-skip marker.
func (db *DB) TruePositives(ctx context.Context, scoreThreshold, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.truePositivesPG(ctx, scoreThreshold, limit)
	}
	return db.truePositivesSQLite(ctx, scoreThreshold, limit)
}

// FalseNegatives returns analyzed top-level bad-labeled samples that do not trigger
// detection (max_crit < 5 AND suspicious_count < 2). These are candidates
// for gap-and-fix.
// Only returns samples with empty status (not yet claimed by a pipeline).
func (db *DB) FalseNegatives(ctx context.Context, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.falseNegativesPG(ctx, limit)
	}
	return db.falseNegativesSQLite(ctx, limit)
}

// FalsePositivesLight is like FalsePositives but omits CleaveResult/LitmusResult.
func (db *DB) FalsePositivesLight(ctx context.Context, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.falsePositivesLightPG(ctx, limit)
	}
	return db.falsePositivesLightSQLite(ctx, limit)
}

// FalseNegativesLight is like FalseNegatives but omits CleaveResult/LitmusResult.
func (db *DB) FalseNegativesLight(ctx context.Context, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.falseNegativesLightPG(ctx, limit)
	}
	return db.falseNegativesLightSQLite(ctx, limit)
}

// BenignReview returns known-bad files that were flipped to good by a BENIGN
// marker, but whose score still looks bad enough to warrant manual review.
// Only returns marker-labeled misclassifications with empty status.
func (db *DB) BenignReview(ctx context.Context, scoreThreshold, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.benignReviewPG(ctx, scoreThreshold, limit)
	}
	return db.benignReviewSQLite(ctx, scoreThreshold, limit)
}

// BadReview returns known-good files that were flipped to bad by a BAD marker,
// but whose score still looks benign enough to warrant manual review.
// Only returns marker-labeled misclassifications with empty status.
func (db *DB) BadReview(ctx context.Context, scoreThreshold, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.badReviewPG(ctx, scoreThreshold, limit)
	}
	return db.badReviewSQLite(ctx, scoreThreshold, limit)
}

// TriageFilter optionally narrows triage queries to an ecosystem or file type.
// All triage filters exclude reviewed inconclusive and dual-use classifications,
// including legacy purgatory rows, before ranking or limiting candidates.
type TriageFilter struct {
	// Field order is chosen for alignment (time.Time, then strings, then the
	// int) rather than for reading order; govet's fieldalignment enforces it.

	// MinAnalyzedAt, when non-zero, drops rows analyzed before it. A row's
	// queue membership (max_crit, suspicious_count, litmus_class) is whatever
	// its last scan computed, so an old analysis is a stale claim: current
	// traits may already catch a sample the queue still lists as a miss.
	// Bounding the window trades reach for a verdict worth spending a premium
	// triage on. Zero means no bound — take the stalest rows in the table and
	// let ExcludeReportType clear out the ones that turn out to be already
	// fixed.
	MinAnalyzedAt time.Time

	Ecosystem string // e.g. "wolfi", "archlinux" — empty means no filter
	FileType  string // e.g. "apk", "pkg.tar.zst" — empty means no filter

	// ExcludeReportType, when set, drops rows carrying a report of this type
	// filed after their last analysis. This is what keeps a TriageStale queue
	// from jamming: unlike the newest-first queues, which are pushed along by
	// fresh arrivals, a stale queue's head does not move on its own, so a
	// sample nothing can be done about would sit at the top being re-selected
	// every cooldown expiry forever. Filing a report parks it. Comparing
	// against analyzed_at (rather than suppressing outright) is what makes it
	// self-resetting: a re-scan produces a new verdict and the sample becomes
	// eligible again, which is exactly the question a staleness queue asks.
	ExcludeReportType string

	// AttemptReportType, with MaxAttempts > 0, limits how many completed
	// attempts of that report type a sample may receive. Unlike
	// ExcludeReportType this is a lifetime budget: callers use a distinct type
	// per queue, and an operator can explicitly clear or rename those reports to
	// re-admit a stalled sample. Infrastructure failures should not be reported
	// as attempts.
	AttemptReportType string

	// ExcludeSHA256 skips a consumer's active claims and cooldowns before
	// ranking and limiting results, so they cannot hide the rest of a queue.
	ExcludeSHA256 []string

	// Order ranks the queue. See TriageOrder.
	Order       TriageOrder
	MaxAttempts int
}

// TriageOrder selects how a triage queue ranks its candidates.
type TriageOrder int

const (
	// TriageNewest ranks most-recently-added first (created_at DESC, id DESC).
	// The queues self-drain — a row leaves when the fix lands — and fresh
	// arrivals continuously refresh the head, so an unfixable sample sinks on
	// its own. That property is why this ordering needs no drain machinery, and
	// also why it never reaches the backlog: while arrivals outpace triage the
	// cursor never descends past the newest few days.
	TriageNewest TriageOrder = iota

	// TriageStale ranks least-recently-analyzed first (analyzed_at ASC NULLS
	// LAST) — the rows whose verdict rests on the oldest trait set. Reaches the
	// backlog the newest-first ordering cannot, and unlike ordering by
	// created_at it is self-advancing: re-analysis bumps analyzed_at and moves
	// the row to the back of its own queue. Requires the matching
	// idx_samples_*_stale partial index; see the migration list.
	TriageStale

	// TriageInteresting ranks externally corroborated and strongly detected
	// samples first, then the oldest analysis within equal evidence. It is for
	// adjudication queues such as review and new; repair queues have different
	// notions of value and retain their queue-specific ordering.
	TriageInteresting

	// TriageRepair is TriageInteresting's mirror, for the false-positive repair
	// queues: UNcorroborated first, newest within each bucket.
	//
	// The inversion is the whole point. If we flag a file and no threat feed,
	// scanner or advisory has ever cited it, the only party claiming it is bad
	// is us — which is what an over-firing rule looks like from the outside.
	// When somebody else DOES cite it, our detection is most likely right and it
	// is the benign LABEL that is wrong, which is the second queue's question,
	// not a repair. So the rows least likely to be real detections sort first.
	//
	// corroborated is a boolean, so this is a two-bucket partition rather than a
	// sort: with the matching idx_samples_*_repair partial index the walk is an
	// ordered scan of the uncorroborated bucket and then the corroborated one,
	// with no sort node at all. Keep the spelling byte-compatible with that
	// index or the planner sorts the whole partition instead.
	TriageRepair
)

// TriageBad returns analyzed top-level bad-labeled samples that Cleave did not
// detect: no hostile finding and fewer than two suspicious-or-hostile findings
// (max_crit < 5 AND suspicious_count < 2). This is the exact inverse of
// Cyclotron's AnalysisReport.Detected predicate, so a successful repair leaves
// the queue without requiring a separate drain marker.
//
// Skipped rows are excluded (skip = ”), matching TriageHighest/TriageLowest.
// A skip means the sample cannot be worked: 'missing' and 'corrupt' have no
// bytes to fetch, 'unsupported' is a type cleave cannot parse, so no trait can
// be written for it. Selecting them spent a batch slot to reach a dead end.
// Empty paths are excluded too ([triageServablePathSQL]): reference-only rows
// (registry sidecars, fetched deps not yet uploaded) are permanently unservable.
func (db *DB) TriageBad(ctx context.Context, limit int, analyzedAfter time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageBadPG(ctx, limit, analyzedAfter, f)
	}
	return db.triageBadSQLite(ctx, limit, analyzedAfter, f)
}

// TriageGood returns analyzed top-level good-labeled samples that trip Cleave
// detection — a hostile trait (max_crit >= 5) or a second suspicious-or-hostile
// trait (suspicious_count >= 2) — taking up to limit of the most recently added
// (created_at).
//
// NOT a registered queue any more (2026-08-30): the "good" queue was replaced by
// the unconvicted pair, which cuts the same population by severity instead of by
// label. This selector survives for `hopper export`, whose dataset names are a
// downstream contract. Nothing else calls it, and triage should not — the pair
// is disjoint and the export is not.
func (db *DB) TriageGood(ctx context.Context, limit int, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageGoodPG(ctx, limit, f)
	}
	return db.triageGoodSQLite(ctx, limit, f)
}

// TriageHighest returns good-labeled samples at the TOP of their own
// file_type's score distribution — each route's top-K by litmus_score
// (triagePerRouteK), every route's #1 ranked before any route's #2. These are
// the rows that pin each route's operating point: a per-route threshold is an
// interpolated quantile over the slice's highest-scoring benigns, so a single
// mislabelled or genuinely hard benign caps the recall reported for its whole
// filetype.
//
// Two properties of the 2026-08-03 redesign are deliberate:
//   - No litmus_class gate. The threshold-pinning band sits just BELOW the
//     hostile cutoff by construction (the threshold is placed at/above the
//     top benign), so a `class >= hostile` gate could only ever see
//     already-flagged FPs, never the files that actually set the threshold.
//     Class-NULL backfill lag stops mattering for the same reason.
//   - Per-route windows, not a global score window. A global top-N never
//     exits the tie band at score 1.0 (~70k good members), so routes whose
//     FPs top out below 1.0 (PE: 0.997) were structurally unreachable.
//
// The unit of work is the archive, not the member: the query finds hot good
// members (no parent = ” predicate — 95.8% of benign PE scoring >= 0.9999 are
// members, which every other selector excludes), then collapses them to their
// root archive and returns one row per archive, ranked by its hottest member.
// The worker fetches and judges that whole archive, so its provenance and
// sibling files inform the call; the drain is keyed on the root, so one ruling
// covers every hot member inside. A root is returned only when its own sample
// is labelled good or unknown — a bad-labelled archive belongs to TriageLowest,
// whose members it holds. skip = ” matches collimator's LABELED_WHERE, so the
// queue only holds rows that actually reach training; fixing a row the trainer
// already ignores moves nothing. createdBefore keeps the queue off the
// newest-first end of the table, where the unconvicted pair is already working.
//
// Members whose path carries no "!!" archive delimiter, or whose parent row is
// itself absent, are excluded: the API cannot extract them (it answers 422 /
// "parent not found", permanently), so a presence probe would spend a round
// trip to learn what the row already says.
//
// Samples carrying a ReportTypeMissing marker newer than missingBefore are
// suppressed: on an incomplete mirror ~70% of the top of this queue by score
// has no bytes on disk, and without an expiring marker those rows would never
// drain and would eventually fill the selection window.
// perRouteK bounds each route's candidate window; pass triagePerRouteK to
// select a batch, or the depth cap to count the whole population (see
// Queue.Count -- the count is this same selection with its bounds lifted).
func (db *DB) TriageHighest(ctx context.Context, limit, perRouteK int, createdBefore, missingBefore, analyzedAfter time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageHighestPG(ctx, limit, perRouteK, createdBefore, missingBefore, analyzedAfter, f)
	}
	return db.triageHighestSQLite(ctx, limit, perRouteK, createdBefore, missingBefore, analyzedAfter, f)
}

// TriageLowest is TriageHighest's mirror: each file_type's bottom-K
// bad-labeled samples by ascending litmus_score (triagePerRouteK, rank-first
// across routes) — the best-hidden detection misses. Like the mirror it
// carries no litmus_class gate (2026-08-03): per-route bottom-K IS "scored
// clean" without depending on class derivation or its backfill.
//
// It drains per member rather than per archive, unlike TriageHighest. A bad
// archive's malice lives in a few files while the rest is inert content that
// inherited the label at explode time (hopper.go: members take the parent's
// label under containment), so each member needs its own verdict and one
// archive-level ruling must not speak for files it never opened.
//
// skip = ” does most of the filtering here: ~97% of low-scoring bad members
// already carry skip-benign-archive-item, which collimator's LABELED_WHERE
// excludes from training, so their inherited label harms nothing and they are
// not worth a review. What remains — ~25k members and ~190k top-level rows —
// is labelled bad, scored clean, and actually in the training set.
// The ReportTypeMissing marker is keyed on the root even though the queue's own
// drain is per-member: a verdict applies to one file, but vanished bytes are the
// parent archive's and take every member with them.
// perRouteK: see TriageHighest.
func (db *DB) TriageLowest(ctx context.Context, limit, perRouteK int, createdBefore, missingBefore, analyzedAfter time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageLowestPG(ctx, limit, perRouteK, createdBefore, missingBefore, analyzedAfter, f)
	}
	return db.triageLowestSQLite(ctx, limit, perRouteK, createdBefore, missingBefore, analyzedAfter, f)
}

// TriageStranded returns bad-labeled parent archives that still contain
// good-labeled members with real findings (score > 0, max_crit >= notable)
// whose benign label was inherited before the parent's conviction — never
// individually reviewed (label_source not cyclotron:*). Those members sit in
// the benign training and threshold pools while living inside convicted
// archives; measured 2026-08-03: ~77k stranded members, ~36k scoring >= 0.9.
//
// Unit of work is the ARCHIVE (dedup by parent, ranked by its riskiest
// member's score descending) — the worker fetches and judges the whole
// package for context — but the drain is PER MEMBER ('stranded' reports), so
// an archive resurfaces until every qualifying member has been examined, and
// a ruling never silently covers members the judge did not see. Companion
// StrandedMembers lists the members awaiting verdicts for one root.
func (db *DB) TriageStranded(ctx context.Context, limit int, createdBefore, missingBefore time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageStrandedPG(ctx, limit, createdBefore, missingBefore, f)
	}
	return db.triageStrandedSQLite(ctx, limit, createdBefore, missingBefore, f)
}

// TriageStrandedPopulation returns the stranded MEMBERS awaiting a verdict —
// the same predicate TriageStranded selects from, without the collapse to
// parent archives. It backs the queue's depth, and it exists because counting
// through the archive selector is both the wrong number and an expensive way to
// get it.
//
// Wrong number: members are what the work is measured in. An archive resurfaces
// until every qualifying member inside it has been judged, so "11 archives"
// understates a backlog that is really 68 rulings.
//
// Expensive: the archive selector's `ORDER BY score DESC LIMIT strandedInnerScan`
// is an ordered index walk that probes three times per row, and it stops early
// only if it can fill that limit. The population is far smaller than the limit,
// so it never can — it walks the whole of the stranded member index every
// time, measured at 17.3s against 0.6s for this. That is the classic rare-
// predicate trap the bad/sighted selectors already carry indexes to avoid: cost
// scales with how RARE the population is, not how large.
//
// No ORDER BY here for the same reason. Ordering is what forces the walk; a
// count does not care what order it counts in.
func (db *DB) TriageStrandedPopulation(ctx context.Context, limit int, createdBefore, missingBefore time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageStrandedPopulationPG(ctx, limit, createdBefore, missingBefore, f)
	}
	return db.triageStrandedPopulationSQLite(ctx, limit, createdBefore, missingBefore, f)
}

// StrandedMembers lists root's stranded members still awaiting a per-member
// verdict — the same population TriageStranded's inner scan walks, filtered
// to one archive, risk-score descending. The worker uses it to name the
// members in the batch prompt and to know which shas to rule and drain.
func (db *DB) StrandedMembers(ctx context.Context, root string) ([]*Sample, error) {
	if db.pool != nil {
		rows, err := db.pool.Query(ctx,
			`SELECT `+pgSampleCols+` FROM samples
			 WHERE label = 'good' AND cleave_result IS NOT NULL AND skip = ''
			   AND parent = $1 AND path LIKE '%!!%'
			   AND score > 0 AND max_crit >= `+strconv.Itoa(strandedMemberCrit)+`
			   AND label_source NOT LIKE 'cyclotron:%'
			   AND NOT EXISTS (SELECT 1 FROM reports r
			                   WHERE r.sha256 = samples.sha256 AND r.report_type = 'stranded')
			 ORDER BY score DESC, id DESC`, root)
		if err != nil {
			return nil, fmt.Errorf("hopper: stranded members: %w", err)
		}
		return scanPGSamples(rows)
	}
	//nolint:gosec // G202: the concatenated parts are the constant column list and a constant int; root is bound as a ? parameter.
	rows, err := db.lite.QueryContext(ctx,
		`SELECT `+liteSampleCols+` FROM samples
		 WHERE label = 'good' AND cleave_result IS NOT NULL AND skip = ''
		   AND parent = ? AND path LIKE '%!!%'
		   AND score > 0 AND max_crit >= `+strconv.Itoa(strandedMemberCrit)+`
		   AND label_source NOT LIKE 'cyclotron:%'
		   AND NOT EXISTS (SELECT 1 FROM reports r
		                   WHERE r.sha256 = samples.sha256 AND r.report_type = 'stranded')
		 ORDER BY score DESC, id DESC`, root)
	if err != nil {
		return nil, fmt.Errorf("hopper: stranded members: %w", err)
	}
	return scanLiteSamples(rows)
}

// TriageNew returns analyzed top-level unknown-labeled samples outside the
// review pool that cleave flagged with at least one suspicious-or-hostile
// finding (suspicious_count >= 1), taking up to limit of the most recently
// added (created_at). The review pool is a separate, explicit queue; keeping it
// out of this selector prevents two workers from judging the same sample.
//
// Like TriageGood, no longer a registered queue: suspicious_count >= 1 is
// exactly max_crit >= 4, so this population is the unconvicted pair's, split
// across its two severity tiers. Retained for `hopper export`.
// Empty paths are excluded ([triageServablePathSQL]): explode records
// registry/fetched references with samples.path ” and no bytes to fetch.
func (db *DB) TriageNew(ctx context.Context, limit int, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageNewPG(ctx, limit, f)
	}
	return db.triageNewSQLite(ctx, limit, f)
}

// TriageReview returns every analyzed top-level unknown-labeled sample in the
// review pool, taking up to limit of the most recently added. Review membership
// is the disposition: promoter puts a sample there after exactly one bad signal,
// including signals that do not appear in cleave_result, so this selector must
// not add a detection predicate. A good/bad ruling moves and relabels the sample
// out of the pool, which drains the queue.
func (db *DB) TriageReview(ctx context.Context, limit int, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageReviewPG(ctx, limit, f)
	}
	return db.triageReviewSQLite(ctx, limit, f)
}

// versionDriftProbeBudget caps how many candidates version-drift tests for a
// clean earlier release before it stops looking.
//
// This is the bound that matters. The sibling test is a per-row probe the index
// cannot absorb and few rows pass it, so an unbounded walk costs whatever the
// corpus happens to hold — which on 2026-08-31 was 118 consecutive timeouts and
// a queue that never ran once, and kept timing out after a 7-day window was
// added, because bounding the population is not the same as bounding the work.
//
// Capping the probes makes the cost the same every poll regardless of corpus
// size. The trade is reach: if none of the newest candidates has a clean
// sibling, the queue returns empty rather than digging. That is the right way
// round for a newest-first queue whose whole subject is a package that changed
// recently.
const versionDriftProbeBudget = 5000

// TriageVersionDrift returns unconvicted samples that fire, from packages whose
// earlier release is labelled good and fires nothing. See
// [triageVersionDriftCandidates] for why the comparison is by arrival rather than by
// parsed version.
//
// It pays twice: a real between-release compromise and a newly over-firing rule
// look identical from one file, and both are worth finding. The clean sibling is
// the evidence that separates them.
//
// createdAfter is not optional in practice — see [VersionDriftWindow]. The
// sibling probe is a per-row filter the index cannot absorb, so an unbounded
// walk overruns the API's query budget rather than merely running slowly.
func (db *DB) TriageVersionDrift(ctx context.Context, limit int, createdAfter time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageVersionDriftPG(ctx, limit, createdAfter, f)
	}
	return db.triageVersionDriftSQLite(ctx, limit, createdAfter, f)
}

// fpTraitWindow is how many recent good-pool rows fp-trait ranks traits within.
//
// Bounded on purpose, and this is the design decision that lets the queue exist
// without a new table. Ranking traits across the whole good pool means an
// aggregate over tens of millions of rows on every poll — the load the queue is
// supposed to REDUCE. Ranking within the most recent window is one ordered
// index walk, and it also answers the better question: an operator fixing false
// positives cares which rule is over-firing NOW, not which one accumulated the
// largest historical total before someone already loosened it.
const fpTraitWindow = 5000

// TriageFPTrait returns samples that all fire the SAME over-firing trait: the
// one appearing on the most benign-labelled samples in the recent window.
//
// Every other queue hands the model N unrelated false positives and asks it to
// find N separate defects. One bad rule can produce thousands of them, so that
// is N passes to fix a thing that is one edit. This queue clusters the batch on
// a single trait instead, which is what makes the pattern visible: twenty benign
// files that all trip trait X show what X actually matches in a way one file
// never can.
//
// The unit of work stays a SAMPLE, not a trait — the registry hands consumers
// []*Sample and a trait is not one. The trait only chooses which samples.
//
// Both steps run inside the same bounded window, so the whole thing is one
// ordered walk of idx_samples_fp_trait_newest plus an aggregate over at most
// fpTraitWindow rows. The window carries only (id, traits) and the full columns
// are fetched by primary key for the handful of rows actually returned — the
// ranking needs the traits of thousands of samples but the metadata of none of
// them. Self-draining: loosening the trait drops its samples below max_crit >= 4
// and the next pass ranks whatever is now worst.
func (db *DB) TriageFPTrait(ctx context.Context, limit int, analyzedAfter time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageFPTraitPG(ctx, limit, analyzedAfter, f)
	}
	return db.triageFPTraitSQLite(ctx, limit, analyzedAfter, f)
}

// TriageUnconvictedHostile returns top-level samples nothing has convicted
// (label good or unknown) that our rule engine flags HOSTILE (max_crit >= 5).
// These are the costliest disagreements we hold: either a benign file is being
// called malware by a rule that needs loosening, or an unlabelled file really is
// malware and needs settling. See [triageUnconvictedHostileWhere].
//
// Ordering is the caller's: TriageRepair puts uncorroborated rows first (the
// likeliest false positives), TriageStale walks the backlog. Both drain by the
// findings dropping below the bar, so the newest-first and repair orderings need
// no report; the stale ordering does (see ExcludeReportType).
func (db *DB) TriageUnconvictedHostile(ctx context.Context, limit int, analyzedAfter time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageUnconvictedHostilePG(ctx, limit, analyzedAfter, f)
	}
	return db.triageUnconvictedHostileSQLite(ctx, limit, analyzedAfter, f)
}

// TriageUnconvictedSuspicious is the hostile tier's lower half: unconvicted
// top-level samples whose worst finding is SUSPICIOUS (max_crit = 4), with the
// label-conditional count bar described at [triageUnconvictedSuspiciousWhere].
func (db *DB) TriageUnconvictedSuspicious(ctx context.Context, limit int, analyzedAfter time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageUnconvictedSuspiciousPG(ctx, limit, analyzedAfter, f)
	}
	return db.triageUnconvictedSuspiciousSQLite(ctx, limit, analyzedAfter, f)
}

// TriageDiscord returns top-level samples our two detectors disagree about —
// the rule engine hostile while the ML ensemble is benign, or the ensemble
// hostile while the rules are quiet. Label-agnostic by design; see
// [triageDiscordWhere] for how the standing label reads against each half.
func (db *DB) TriageDiscord(ctx context.Context, limit int, analyzedAfter time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageDiscordPG(ctx, limit, analyzedAfter, f)
	}
	return db.triageDiscordSQLite(ctx, limit, analyzedAfter, f)
}

// TriageSighted returns analyzed top-level, non-bad samples covered by a
// malicious or suspicious sightings-ledger claim. Digest subjects match the
// exact bytes. A package subject matches the exact sample version when Affected
// is set and all versions when it is empty. Vulnerability claims do not qualify.
// The legacy sighted label is deliberately not a membership predicate: it is a
// disposition that can drift from the evidence ledger, not evidence itself.
//
// Results are ordered by the newest matching sighting first, then by sample
// creation time. A bad ruling drains by relabelling; any completed judgement
// also writes a "sighted" report, which drains a confirmed good/unknown ruling.
// Skipped or unservable rows are excluded because they cannot be reviewed.
//
// freshAfter is the boundary this queue shares with TriageSightedPinned, which
// serves the version-pinned claims newer than it. Rows on that side are
// excluded here so the two are disjoint; a claim crossing the boundary leaves
// that queue and appears in this one, with nothing to migrate.
func (db *DB) TriageSighted(ctx context.Context, limit int, freshAfter time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageSightedPG(ctx, limit, freshAfter, f)
	}
	return db.triageSightedSQLite(ctx, limit, freshAfter, f)
}

// TriageSightedPinned returns samples a source has named BY VERSION inside the
// freshAfter window and that nobody has adjudicated yet: the claim says "this
// release is malicious", not "this package is", and it arrived today.
//
// It is the sharp end of the sightings ledger. Someone outside has already done
// the identification, named the exact release, and published it in the last
// day — so the work is confirmation rather than discovery, and every hour it
// waits is an hour a named-bad release sits unlabelled in our corpus.
//
// The population is bounded by both bars — a pinned version, inside the window
// — and dropping either would admit a tail. It is small but not "one or two
// rows", as this comment once claimed: a single advisory import can pin dozens
// of releases in one go (one source listed nineteen versions of one package on
// 2026-09-23). That is why the order matters more than the size: rows are served
// oldest-first by first sighting, a few per package per round (see
// sightedPinnedPerPackage), so no package can monopolize a page and no row
// waits behind claims that arrived after it. Newest-first ordering, used until
// 2026-09-24, did the opposite: the rows that had waited longest were the ones
// that aged out of the window unjudged.
//
// TriageSighted excludes exactly this set (triageSightedNotPinnedSQL), so the
// two are disjoint, and a row that ages out of the window joins the ordinary
// queue with no hand-off.
func (db *DB) TriageSightedPinned(ctx context.Context, limit int, freshAfter time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageSightedPinnedPG(ctx, limit, freshAfter, f)
	}
	return db.triageSightedPinnedSQLite(ctx, limit, freshAfter, f)
}

// TriageFallout returns analyzed top-level litmus-hostile samples (class 2)
// that are either UNDESCRIBED or UNCORROBORATED, taking up to limit of the most
// recently added (created_at), restricted to rows created after createdAfter.
//
// Undescribed means llm_result is NULL or its interpretation is empty (a failed
// pass stores only an error): the page shows a hostile verdict with no rationale
// line. Uncorroborated means samples.corroborated is false: we call it hostile
// and no outside source has ever cited it.
//
// One queue rather than two because measurement said they are one population.
// Over a 7-day window: 337 samples on the page, 11 undescribed, 229
// uncorroborated, and every undescribed sample was also uncorroborated — the
// undescribed set was a strict subset, contributing nothing of its own. Two
// queues over those populations would have run the same worker against the same
// rows for two reasons, and the smaller reason would have been 5% of the work.
//
// The two halves want different products, which the reviewer's prompt handles
// rather than the selector: an undescribed sample needs a rationale (the
// write-back's interpret pass stores it), an uncorroborated one needs its
// hostile verdict re-examined now that nobody outside has backed it up. A
// completed judgement satisfies whichever applied.
// This is the population prism's /fallout page renders with no rationale line:
// litmus classified the bytes hostile but no reasoning pass ever ran (arrivals
// outpace unconvicted:suspicious, which ranks a litmus-hostile sample no higher
// than any other suspicious unknown) or the pass failed. There is deliberately no label
// predicate — the page has none either, and most of the population is unlabeled.
// Two drains: storing an interpretation (the write-back scan's interpret pass)
// removes the row from the predicate, and rows carrying a reports row of type
// "fallout" are skipped permanently — the reviewer files it on a completed
// judgement, which covers samples whose interpret pass errors (large renders
// overflow the endpoint) and would otherwise re-select every cooldown until
// they aged out of the createdAfter window. A review-72h or review-30d report
// parks a row the same way: those queues judge the same hostile call (see
// hostileReviewParkSQL).
// Registry sidecars are excluded (file_type), empty paths are excluded
// ([triageServablePathSQL] — covers fetched deps that share the same
// unservable shape), and containment is judged by the sample_locations ledger,
// all mirroring the feed query the page is built on.
func (db *DB) TriageFallout(ctx context.Context, limit int, createdAfter time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageFalloutPG(ctx, limit, createdAfter, f)
	}
	return db.triageFalloutSQLite(ctx, limit, createdAfter, f)
}

// TrustedBadSources are the sighting sources that independently host or curate
// malware rather than merely predict it — forager's straight-to-bad feeds
// (ThreatFeed Category "bad") plus the hash corpora it records via
// RecordHashSightings. A claim from any one of them is strong enough on its own
// to dispute a good label; vendor-prediction feeds (aikido, socket, safedep, …)
// are not listed and only count toward the two-independent-sources bar.
//
// A FALLBACK, not the authority. parallax owns this judgement now — it sits on
// the source definitions themselves (parallax.Info, StandsAlone), which is
// where a claim about a source belongs and where a newly added one carries it
// automatically. hopper cannot read that: everything imports hopper, so hopper
// imports almost nothing. Every caller of a query taking this list should pass
// sources.StandsAlone() instead; this exists for the ones that have no parallax
// to ask, and will drift the day somebody adds a source and only tells one of
// the two. Prefer the parallax list wherever there is a choice.
var TrustedBadSources = []string{
	"bazaar",    // MalwareBazaar: hosts the bytes
	"virussign", // VirusSign: hosts the bytes
	"malshare",  // MalShare: hosts the bytes
	"vxug",      // vx-underground: hosts the bytes
	"osm",       // opensourcemalware.com: curated malware-report registry
	"osv",       // OSV MAL-* advisories
	"ghsa",      // GitHub malware advisories
	"extsentry", // browser-extension malware registry
	"vsxsentry", // VS Code extension malware registry
}

// TriageSecondOpinion returns analyzed top-level good-labeled samples whose
// benign label an outside source disputes — a sighting from one of the trusted
// sources, or sightings from two-plus distinct sources — taking up to limit of
// the most recently added (created_at). Samples that trip detection are
// excluded: those are exactly the unconvicted pair's set, and keeping the queues
// disjoint preserves the invariant that no two triage workers ever hold the
// same sample (they share per-sha tmp dirs); a disputed sample flows here only
// after that pair resolves its detection gap. Rows analyzed at or after
// analyzedBefore are skipped (a settling window so a just-analyzed sample
// isn't immediately second-guessed), and rows carrying a reports row of type
// "second" newer than the newest trusted sighting are skipped — recording that
// report is how a reviewer drains the queue when the good label stands, and a
// trusted source citing the sample AFTER its review is new evidence that
// re-admits it for one more pass. Candidacy also requires
// samples.corroborated, the denormalized sightings flag; a sample inserted
// after its (unchanged) purl sighting can miss the flip and be invisible here,
// which is accepted — the flag is the system-wide corroboration join and any
// gap is its to heal, not this query's.
func (db *DB) TriageSecondOpinion(ctx context.Context, limit int, trusted []string, analyzedBefore time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageSecondOpinionPG(ctx, limit, trusted, analyzedBefore, f)
	}
	return db.triageSecondOpinionSQLite(ctx, limit, trusted, analyzedBefore, f)
}

// TriageAcquit returns analyzed top-level bad-labeled samples whose conviction
// no outside evidence supports: the sample carries a provenance sidecar (a
// collector fetched it — walked-in dataset corpora have none) with no
// threat-feed record (nothing told us to download it as malware), and no
// sighting has ever cited its sha256 or purl_base. Only strongly detected rows
// qualify (max_crit >= 5 AND suspicious_count >= 2), a deliberately higher bar
// than ordinary detection. This remains disjoint from TriageBad, while samples
// at the confidence boundary belong to neither queue. Rows created at or after
// createdBefore are skipped (a grace window so
// feeds have time to corroborate a fresh conviction), conflict rows are
// skipped (pool reconciliation owns their label; a ruling would be flipped
// right back), and rows carrying a reports row of type "acquit" are skipped
// permanently — recording that report is how a reviewer drains the queue when
// the conviction stands.
func (db *DB) TriageAcquit(ctx context.Context, limit int, createdBefore time.Time, f TriageFilter) ([]*Sample, error) {
	if db.pool != nil {
		return db.triageAcquitPG(ctx, limit, createdBefore, f)
	}
	return db.triageAcquitSQLite(ctx, limit, createdBefore, f)
}

// PromotionCandidates returns up to limit top-level, unknown-labeled samples
// whose stored path is under pathPrefix and whose on-disk mtime is older than
// olderThan, excluding training-skipped rows. Results are ordered by sha256 and
// restricted to sha256 > afterSHA, so a caller pages the indexed sha256 keyspace
// with keyset pagination (an index range-scan, not an ORDER BY random() full
// sort) and can anchor a sweep at a random sha for pseudo-random, unbiased
// coverage. Pass afterSHA="" to start at the keyspace floor.
//
// It is the remote replacement for promoter's local filesystem walk: pathPrefix
// is the source tree (e.g. "pending/foraged/", with the trailing slash so the
// review queue ("review/foraged/") is excluded). Stored paths are
// slash-relative to the data root.
func (db *DB) PromotionCandidates(ctx context.Context, pathPrefix string, olderThan time.Time, afterSHA string, limit int) ([]*Sample, error) {
	return db.CandidatesByLabel(ctx, labelUnknown, pathPrefix, olderThan, afterSHA, limit)
}

// CandidatesByLabel generalizes PromotionCandidates to any pool label: it
// returns up to limit top-level samples carrying label under pathPrefix with
// on-disk mtime older than olderThan, keyset-paginated by sha256 > afterSHA.
// Promoter's sighted→bad pass uses it with label "sighted" and prefix
// "sighted/foraged/".
func (db *DB) CandidatesByLabel(ctx context.Context, label, pathPrefix string, olderThan time.Time, afterSHA string, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.candidatesByLabelPG(ctx, label, pathPrefix, olderThan, afterSHA, limit)
	}
	return db.candidatesByLabelSQLite(ctx, label, pathPrefix, olderThan, afterSHA, limit)
}

// SHACitedUnknowns returns unknown-labeled top-level samples under pathPrefix
// whose exact sha256 has a sightings-ledger entry. Results use the same sha256
// keyset pagination as CandidatesByLabel. PURL-only sightings are deliberately
// excluded: a package citation does not prove that a particular version's
// bytes are the cited artifact.
func (db *DB) SHACitedUnknowns(ctx context.Context, pathPrefix, afterSHA string, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.shaCitedUnknownsPG(ctx, pathPrefix, afterSHA, limit)
	}
	return db.shaCitedUnknownsSQLite(ctx, pathPrefix, afterSHA, limit)
}

// ConflictReview returns samples flagged with a good+bad pool conflict
// (label='bad', skip='conflict'): the same content was asserted both benign
// and malicious in different pool directories. These are resolved to bad
// operationally but excluded from training until a human picks a side.
func (db *DB) ConflictReview(ctx context.Context, scoreThreshold, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.conflictReviewPG(ctx, scoreThreshold, limit)
	}
	return db.conflictReviewSQLite(ctx, scoreThreshold, limit)
}

// CountByStatus returns sample counts grouped by status.
func (db *DB) CountByStatus(ctx context.Context) (map[string]int, error) {
	if db.pool != nil {
		return db.countByStatusPG(ctx)
	}
	return db.countByStatusSQLite(ctx)
}

// CountAnalyzed returns how many samples carry analysis results. On Postgres
// this is an ESTIMATE read from the catalog, accurate to well under a percent
// and free; see countAnalyzedPG for why an exact count is not worth its cost.
// Callers needing an exact figure must count it themselves.
func (db *DB) CountAnalyzed(ctx context.Context) (int64, error) {
	if db.pool != nil {
		return db.countAnalyzedPG(ctx)
	}
	return db.countAnalyzedSQLite(ctx)
}

// ArrivalWatermark is the highest sample id issued so far: a cumulative count of
// everything ever ingested, including rows since deleted.
//
// It is the arrivals half of the dashboard's flow graph. A count(*) would answer
// a different question (how many rows survive) and cost a scan of a 132M-row
// table; max(id) rides the primary key backwards and returns in under a
// millisecond, and a BIGSERIAL never goes backwards, which is exactly the
// property a cumulative counter needs. Differences between consecutive samples
// are the ingest rate.
func (db *DB) ArrivalWatermark(ctx context.Context) (int64, error) {
	var n *int64
	var err error
	if db.pool != nil {
		err = db.pool.QueryRow(ctx, `SELECT max(id) FROM samples`).Scan(&n)
	} else {
		err = db.lite.QueryRowContext(ctx, `SELECT max(id) FROM samples`).Scan(&n)
	}
	if err != nil {
		return 0, fmt.Errorf("hopper: arrival watermark: %w", err)
	}
	if n == nil {
		return 0, nil // empty table
	}
	return *n, nil
}

// CountPending returns the number of samples awaiting analysis
// (matching the claim query criteria: no cleave result, not skipped, not a child).
func (db *DB) CountPending(ctx context.Context) (int64, error) {
	const q = `SELECT count(*) FROM samples ` +
		`WHERE cleave_result IS NULL AND skip = '' AND parent = ''`
	var n int64
	var err error
	if db.pool != nil {
		err = db.pool.QueryRow(ctx, q).Scan(&n)
	} else {
		err = db.lite.QueryRowContext(ctx, q).Scan(&n)
	}
	return n, err
}

// RescanDepths is how much re-analysis work is queued, split by the claim tier
// that drains it. The three are genuinely different populations, not one number
// cut three ways, so an operator surface that collapses them hides the thing it
// is being read for.
//
// It exists because the dashboard's "Rescan queue" card used to be
// [DB.CountRescanPending] alone -- the stale-traits tier -- and reported
// "0 pending / stale traits disabled" while 123,921 rows sat in the repair
// tier and were in fact being handed out. A card naming a whole class of work
// and counting one tier of it is worse than no card: it reads as authoritative
// and is wrong in the direction that stops anyone investigating.
type RescanDepths struct {
	// Forced is tier 0: rescan_priority = 2, an operator or prism's per-file
	// rescan button. Drained ahead of the unanalyzed backlog.
	Forced int64
	// Repair is tier 1b: rescan_priority = 1, bulk background re-analysis.
	// Drained behind the unanalyzed backlog.
	Repair int64
	// Age is tier 3: servable samples whose last analysis is older than
	// rescanAge. No companion "enabled" flag: unlike the stale-traits tier it
	// replaced, this one cannot be switched off by a missing traits version, so
	// zero here means caught up and nothing else.
	Age int64
	// MissingLLM is tier 2b: samples that fired at a real level, carry no LLM
	// rationale, and have not been offered for one yet.
	//
	// Counted here rather than left to its own surface because a tier absent
	// from the depth card is a tier nobody notices has stopped -- which is
	// precisely how its predecessor ran for months at zero. It is re-analysis
	// work drained by the claim ladder, so it belongs in the same total the
	// HopperRescanNotDraining alert watches.
	MissingLLM int64
}

// Total is the whole re-analysis backlog across tiers.
func (d RescanDepths) Total() int64 { return d.Forced + d.Repair + d.Age + d.MissingLLM }

// RescanDepths counts queued re-analysis work per tier. rescanAge is the age
// tier's cutoff.
//
// The priority tiers cost one grouped index-only scan of
// idx_samples_rescan_queue_q2, whose predicate is the tiers' own
// (rescan_priority > 0 AND skip = ” AND parent = ”). That is the whole reason
// the index carries skip/parent: counting is a dashboard-cadence query over a
// 130M-row table, and re-checking two columns on the heap for every queued row
// is the difference between an index-only scan of the queue and a probe per
// entry.
func (db *DB) RescanDepths(ctx context.Context, rescanAge time.Duration) (RescanDepths, error) {
	var d RescanDepths
	byPriority, err := db.rescanPriorityDepths(ctx)
	if err != nil {
		return d, err
	}
	d.Forced, d.Repair = byPriority[2], byPriority[1]

	n, err := db.CountRescanPending(ctx, rescanAge)
	if err != nil {
		return d, err
	}
	d.Age = n

	llm, err := db.CountMissingLLM(ctx)
	if err != nil {
		return d, err
	}
	d.MissingLLM = llm
	return d, nil
}

// CountMissingLLM counts samples awaiting an interpret pass, matching
// [DB.MissingLLMCandidates] exactly so the depth and the claimable set are the
// same number. An index-only scan of idx_samples_missing_llm, whose predicate is
// this one.
func (db *DB) CountMissingLLM(ctx context.Context) (int64, error) {
	var n int64
	var err error
	if db.pool != nil {
		err = db.pool.QueryRow(ctx,
			`SELECT count(*) FROM samples `+
				`WHERE cleave_result IS NOT NULL AND skip = '' AND parent = '' AND path <> '' `+
				`AND llm_result IS NULL AND llm_attempted_at IS NULL `+
				`AND lvl IS NOT NULL AND lvl <> -1`).Scan(&n)
	} else {
		lvl := litmusLvlSQLite("")
		err = db.lite.QueryRowContext(ctx,
			`SELECT count(*) FROM samples `+
				`WHERE cleave_result IS NOT NULL AND skip = '' AND parent = '' AND path <> '' `+
				`AND llm_result IS NULL AND llm_attempted_at IS NULL `+
				`AND `+lvl+` IS NOT NULL AND `+lvl+` <> -1`).Scan(&n)
	}
	if err != nil {
		return 0, fmt.Errorf("hopper: count missing llm: %w", err)
	}
	return n, nil
}

// rescanPriorityDepths returns queued row counts keyed by rescan_priority.
func (db *DB) rescanPriorityDepths(ctx context.Context) (map[int]int64, error) {
	if db.pool != nil {
		return db.rescanPriorityDepthsPG(ctx)
	}
	return db.rescanPriorityDepthsSQLite(ctx)
}

// CountRescanPending returns the number of previously analyzed samples the age
// tier can actually hand out: servable, older than rescanAge, and still inside
// the claim-attempt budget.
//
// The attempts guard is here and not just in the claim query so that depth and
// claimable stay the same number. A count that included wedged rows would show
// a backlog nothing can drain, and HopperRescanNotDraining would then be right
// about the symptom and useless about the cause. The cost is that a sample
// which burns MaxClaimAttempts leaves this count silently; it keeps its last
// good verdict and simply stops being refreshed.
//
// This is ONE tier of the rescan backlog. Operator surfaces want
// [DB.RescanDepths]; reach for this directly only when the stale-traits
// population specifically is the question.
func (db *DB) CountRescanPending(ctx context.Context, rescanAge time.Duration) (int64, error) {
	cutoff := time.Now().Add(-rescanAge).UTC()
	var n int64
	var err error
	if db.pool != nil {
		err = db.pool.QueryRow(ctx,
			`SELECT count(*) FROM samples `+
				`WHERE cleave_result IS NOT NULL AND skip = '' AND parent = '' AND path <> '' `+
				`AND analyzed_at < $1 AND attempts < $2`,
			cutoff, maxClaimAttempts).Scan(&n)
	} else {
		err = db.lite.QueryRowContext(ctx,
			`SELECT count(*) FROM samples `+
				`WHERE cleave_result IS NOT NULL AND skip = '' AND parent = '' AND path <> '' `+
				`AND analyzed_at < ? AND attempts < ?`,
			cutoff.Format(time.RFC3339Nano), maxClaimAttempts).Scan(&n)
	}
	return n, err
}

// AnalysisRates summarizes top-level (parent = ”) analysis throughput over a
// window. Children of exploded archives are excluded on purpose: they are
// created already-analyzed in bulk when their parent is processed, so counting
// them inflates throughput by ~80x and makes any ETA against the top-level
// backlog (pending / rescan counts, which are all parent = ”) meaningless.
type AnalysisRates struct {
	TopLevel int64 // top-level samples (re)analyzed in the window
	Rescans  int64 // subset that were re-analyzed (first analysis predates this one)
}

// AnalysisRatesSince counts top-level analyses in the window, split into rescans
// (first_analyzed_at < analyzed_at) and the rest. A first-time analysis stamps
// first_analyzed_at and analyzed_at together, so the strict inequality isolates
// genuine rescans. Divided by the window these give the live top-level and
// rescan rates the dashboard uses for honest queue ETAs: rescans are the lowest
// claim tier, so their rate is a fraction of the overall analysis rate, and the
// overall analysis rate is itself far below the raw files/sec the fleet reports
// once archive members are excluded.
func (db *DB) AnalysisRatesSince(ctx context.Context, window time.Duration) (AnalysisRates, error) {
	since := time.Now().Add(-window).UTC()
	const rescanExpr = `count(CASE WHEN first_analyzed_at IS NOT NULL AND first_analyzed_at < analyzed_at THEN 1 END)`
	var r AnalysisRates
	var err error
	if db.pool != nil {
		err = db.pool.QueryRow(ctx,
			`SELECT count(*), `+rescanExpr+
				` FROM samples WHERE analyzed_at >= $1 AND parent = ''`,
			since).Scan(&r.TopLevel, &r.Rescans)
	} else {
		err = db.lite.QueryRowContext(ctx,
			`SELECT count(*), `+rescanExpr+
				` FROM samples WHERE analyzed_at >= ? AND parent = ''`,
			since.Format(time.RFC3339Nano)).Scan(&r.TopLevel, &r.Rescans)
	}
	return r, err
}

// WorkflowSnapshot returns a compact dashboard-oriented view of freshness,
// queue shape, and recent samples.
func (db *DB) WorkflowSnapshot(ctx context.Context, limit int) (WorkflowSnapshot, error) {
	if limit <= 0 {
		limit = 5
	}
	health, err := db.WorkflowHealth(ctx)
	if err != nil {
		return WorkflowSnapshot{}, err
	}
	backlogs, err := db.WorkflowBacklogs(ctx, limit)
	if err != nil {
		return WorkflowSnapshot{}, err
	}
	latestAdded, err := db.WorkflowLatestAdded(ctx, limit)
	if err != nil {
		return WorkflowSnapshot{}, err
	}
	latestReady, err := db.WorkflowLatestReady(ctx, limit)
	if err != nil {
		return WorkflowSnapshot{}, err
	}
	oldestPending, err := db.WorkflowOldestPending(ctx, limit)
	if err != nil {
		return WorkflowSnapshot{}, err
	}
	return WorkflowSnapshot{
		Health:        health,
		Backlogs:      backlogs,
		LatestAdded:   latestAdded,
		LatestReady:   latestReady,
		OldestPending: oldestPending,
	}, nil
}

// WorkflowHealth returns queue freshness counters for the dashboard.
func (db *DB) WorkflowHealth(ctx context.Context) (WorkflowHealth, error) {
	if db.pool != nil {
		return db.workflowHealthPG(ctx)
	}
	return db.workflowHealthSQLite(ctx)
}

// WorkflowBacklogs returns pending-work grouped by source/feed/ecosystem.
func (db *DB) WorkflowBacklogs(ctx context.Context, limit int) ([]WorkflowBacklog, error) {
	if limit <= 0 {
		limit = 5
	}
	if db.pool != nil {
		return db.workflowBacklogsPG(ctx, limit)
	}
	return db.workflowBacklogsSQLite(ctx, limit)
}

// WorkflowLatestAdded returns the most recently inserted samples.
func (db *DB) WorkflowLatestAdded(ctx context.Context, limit int) ([]WorkflowSample, error) {
	if limit <= 0 {
		limit = 5
	}
	if db.pool != nil {
		return db.workflowLatestAddedPG(ctx, limit)
	}
	return db.workflowLatestAddedSQLite(ctx, limit)
}

// WorkflowLatestReady returns the most recently analyzed samples.
func (db *DB) WorkflowLatestReady(ctx context.Context, limit int) ([]WorkflowSample, error) {
	if limit <= 0 {
		limit = 5
	}
	if db.pool != nil {
		return db.workflowLatestReadyPG(ctx, limit)
	}
	return db.workflowLatestReadySQLite(ctx, limit)
}

// WorkflowOldestPending returns the longest-waiting unanalyzed samples.
func (db *DB) WorkflowOldestPending(ctx context.Context, limit int) ([]WorkflowSample, error) {
	if limit <= 0 {
		limit = 5
	}
	if db.pool != nil {
		return db.workflowOldestPendingPG(ctx, limit)
	}
	return db.workflowOldestPendingSQLite(ctx, limit)
}

// RelativizePaths rewrites sample paths that start with dataRoot so only
// the suffix (relative to dataRoot) is stored. Paths that don't live under
// dataRoot are left untouched — callers pass the dataRoot currently being
// loaded, and anything outside of it is an observation from a different
// deployment that we shouldn't rewrite.
func (db *DB) RelativizePaths(ctx context.Context, dataRoot string) (int64, error) {
	prefix := ""
	if dataRoot != "" {
		prefix = filepath.ToSlash(filepath.Clean(dataRoot)) + "/"
	}
	var n int64
	var err error
	if db.pool != nil {
		n, err = db.relativizePathsPG(ctx, prefix)
	} else {
		n, err = db.relativizePathsSQLite(ctx, prefix)
	}
	if err == nil && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// UpdateSample updates status, cleave result, and updated_at in one operation.
//
// If cleave could not classify the file (fi.FileType == ""), the row is
// deleted instead of updated — matches UpdateCleaveResult's belt-and-suspenders
// rule so the two analysis-save paths stay consistent.
func (db *DB) UpdateSample(ctx context.Context, sha256, status string, result []byte, canonicalSHA256 string) error {
	p := ParseCleaveResult(sha256, result)
	if p.FileInfo.FileType == "" {
		return db.DeleteSample(ctx, sha256)
	}
	if canonicalSHA256 == "" {
		canonicalSHA256 = p.CanonicalSHA
	}
	result = compactCleaveResultForStorage(result)
	if db.pool != nil {
		return db.writeSHA(sha256, db.updateSamplePG(ctx, sha256, status, result, canonicalSHA256, p.FileInfo))
	}
	return db.writeSHA(sha256, db.updateSampleSQLite(ctx, sha256, status, result, canonicalSHA256, p.FileInfo))
}

// SamplesByStatusInPaths returns samples matching status whose path
// starts with one of the given prefixes, ordered by updated_at ASC.
func (db *DB) SamplesByStatusInPaths(ctx context.Context, status string, prefixes []string, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.samplesByStatusInPathsPG(ctx, status, prefixes, limit)
	}
	return db.samplesByStatusInPathsSQLite(ctx, status, prefixes, limit)
}

// FalsePositivesInPaths returns good-labeled samples under the given prefixes
// that trigger detection, with empty status and not marked skip.
func (db *DB) FalsePositivesInPaths(ctx context.Context, prefixes []string, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.seedCandidatesInPathsPG(ctx, prefixes, "good", limit, false)
	}
	return db.seedCandidatesInPathsSQLite(ctx, prefixes, "good", limit, false)
}

// FalseNegativesInPaths returns bad-labeled samples under the given prefixes
// that do not trigger detection, with empty status and not marked skip.
func (db *DB) FalseNegativesInPaths(ctx context.Context, prefixes []string, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.seedCandidatesInPathsPG(ctx, prefixes, "bad", limit, false)
	}
	return db.seedCandidatesInPathsSQLite(ctx, prefixes, "bad", limit, false)
}

// FalsePositivesLightInPaths is like FalsePositivesInPaths but omits CleaveResult/LitmusResult.
func (db *DB) FalsePositivesLightInPaths(ctx context.Context, prefixes []string, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.seedCandidatesInPathsPG(ctx, prefixes, "good", limit, true)
	}
	return db.seedCandidatesInPathsSQLite(ctx, prefixes, "good", limit, true)
}

// FalseNegativesLightInPaths is like FalseNegativesInPaths but omits CleaveResult/LitmusResult.
func (db *DB) FalseNegativesLightInPaths(ctx context.Context, prefixes []string, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.seedCandidatesInPathsPG(ctx, prefixes, "bad", limit, true)
	}
	return db.seedCandidatesInPathsSQLite(ctx, prefixes, "bad", limit, true)
}

// CountByStatusInPaths returns sample counts grouped by status, filtered to
// samples whose path starts with one of the given prefixes.
func (db *DB) CountByStatusInPaths(ctx context.Context, prefixes []string) (map[string]int, error) {
	if db.pool != nil {
		return db.countByStatusInPathsPG(ctx, prefixes)
	}
	return db.countByStatusInPathsSQLite(ctx, prefixes)
}

// AgesByPaths returns a map of path → updated_at for samples under the given
// prefixes. Results are limited to avoid unbounded memory usage; pass 0 for
// a reasonable default (10000).
func (db *DB) AgesByPaths(ctx context.Context, prefixes []string, limit int) (map[string]time.Time, error) {
	if limit <= 0 {
		limit = 10000
	}
	if db.pool != nil {
		return db.agesByPathsPG(ctx, prefixes, limit)
	}
	return db.agesByPathsSQLite(ctx, prefixes, limit)
}

// StaleSamples returns samples under the given path prefixes whose updated_at
// is older than the given threshold, up to limit. Useful for finding samples
// that need re-analysis without loading all ages into memory.
func (db *DB) StaleSamples(ctx context.Context, prefixes []string, olderThan time.Time, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.staleSamplesPG(ctx, prefixes, olderThan, limit)
	}
	return db.staleSamplesSQLite(ctx, prefixes, olderThan, limit)
}

// SamplesByEmbeddedSHA256 returns samples whose cleave_result contains an
// embedded file with the given SHA256. This enables cross-sample dedup and
// incident response queries without fetching JSONB blobs into application code.
//
// PostgreSQL 17+ only (uses JSON_TABLE). Returns an error on SQLite.
func (db *DB) SamplesByEmbeddedSHA256(ctx context.Context, sha256 string, limit int) ([]*Sample, error) {
	if db.pool != nil {
		return db.samplesByEmbeddedSHA256PG(ctx, sha256, limit)
	}
	return db.samplesByEmbeddedSHA256SQLite(ctx, sha256, limit)
}

// BackfillStats reports the outcome of a Backfill run.
type BackfillStats struct {
	Scanned        int64 // rows examined
	Updated        int64 // rows where at least one derivable column changed
	MarkersCleared int64 // skip='misclassified' rows reset to skip='' under the new heuristic
}

// LitmusLevelBackfillStats reports one resumable lvl backfill run. The cursor
// is the highest samples.id examined, not the highest row changed: rows whose
// envelope has no level still need to be passed once, but do not need a write.
type LitmusLevelBackfillStats struct {
	Total   int64
	Scanned int64
	Updated int64
	Cursor  int64
	Done    bool
}

// BackfillPending reports how much work each Backfill pass currently has.
type BackfillPending struct {
	CleaveColumns         int64 // elements / max_crit / suspicious_count from cleave_result
	FileTypeEmpties       int64 // file_type/score/formula left '' by the pre-v7 'fs'-only expression
	ArchiveMemberLitmus   int64 // archive members that still carry the parent's litmus_result blob
	ArchiveMemberAnalyzed int64 // archive members missing analyzed_at while their parent has it
	StaleGoodMarkers      int64 // good marker misclassification skips that can be cleared
	StaleBadMarkers       int64 // bad marker misclassification skips that can be cleared
}

// TotalRows is the sum of all pending backfill rows across passes.
func (p BackfillPending) TotalRows() int64 {
	return p.CleaveColumns + p.FileTypeEmpties + p.ArchiveMemberLitmus + p.ArchiveMemberAnalyzed + p.StaleGoodMarkers + p.StaleBadMarkers
}

const (
	archiveMemberLitmusBackfillBatch = 5000
	archiveMemberLitmusWorkers       = 24
)

// Backfill re-derives mutable columns from cleave_result and litmus_result,
// updating rows where the stored values disagree with what the parsers produce.
// Useful after parser changes or for rows that pre-date a column being
// populated on write.
//
// Currently backfills: elements, max_crit, suspicious_count, archive member
// litmus_result, archive member analyzed_at, and stale misclassified markers.
func (db *DB) Backfill(ctx context.Context) (BackfillStats, error) {
	var stats BackfillStats
	var err error
	if db.pool != nil {
		stats, err = db.backfillPG(ctx)
	} else {
		stats, err = db.backfillSQLite(ctx)
	}
	if err == nil {
		db.flushLookups()
	}
	return stats, err
}

// BackfillPending counts rows matched by each explicit Backfill pass.
func (db *DB) BackfillPending(ctx context.Context) (BackfillPending, error) {
	if db.pool != nil {
		return db.backfillPendingPG(ctx)
	}
	return db.backfillPendingSQLite(ctx)
}

// RehealCleaveCrit repairs max_crit/suspicious_count for rows the Postgres
// samples_derive_cleave_cols trigger zeroed before it learned the v8 'traits'
// trait key (see rehealCleaveCritPG). It is Postgres-only: the SQLite path
// derives these columns in Go via ParseCleaveResult, which has been v8-aware
// since the format landed, so SQLite rows were never affected. Returns the
// number of rows repaired.
func (db *DB) RehealCleaveCrit(ctx context.Context) (int64, error) {
	if db.pool == nil {
		return 0, nil
	}
	n, err := db.rehealCleaveCritPG(ctx)
	if err == nil && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// BackfillPURL fills samples.purl_base for top-level rows that have a package
// coordinate but no stored PURL identity, rebuilding it from the ecosystem +
// package columns via the shared pkgparse builder (see backfillPURLPG). It never
// overwrites an existing purl_base. Postgres-only; the SQLite path is unused for
// this repair. Returns the number of rows filled.
func (db *DB) BackfillPURL(ctx context.Context) (int64, error) {
	if db.pool == nil {
		return 0, nil
	}
	n, err := db.backfillPURLPG(ctx)
	if err == nil && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// CanonicalizePURLBases rewrites stored samples.purl_base values onto the
// current canonical spelling, in id-cursor batches that never lock more than
// one batch of rows at a time (see canonicalizePURLBasesPG). Idempotent and
// resumable; dryRun only reports. Postgres-only; the SQLite path is unused for
// this repair. Returns the number of rows rewritten (or that would be).
func (db *DB) CanonicalizePURLBases(ctx context.Context, dryRun bool) (int64, error) {
	if db.pool == nil {
		return 0, nil
	}
	n, err := db.canonicalizePURLBasesPG(ctx, dryRun)
	if err == nil && !dryRun && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// RepairStandaloneParents clears samples.parent on rows whose bytes are stored
// on disk under their own sha, so handleFile serves them directly instead of
// trying to extract them from an archive (see repairStandaloneParentsPG).
// Idempotent and resumable; dryRun only reports. Postgres-only. Returns the
// number of rows repaired (or that would be).
func (db *DB) RepairStandaloneParents(ctx context.Context, dryRun bool) (int64, error) {
	if db.pool == nil {
		return 0, nil
	}
	n, err := db.repairStandaloneParentsPG(ctx, dryRun)
	if err == nil && !dryRun && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// RemarkCorroborated re-derives samples.corroborated from the whole sightings
// ledger, returning how many samples were newly flagged. Postgres-only, like
// the canonicalisers it follows; the SQLite backend has no such maintenance
// path. See remarkCorroboratedPG for why it only ever sets the flag.
func (db *DB) RemarkCorroborated(ctx context.Context) (int64, error) {
	if db.pool == nil {
		return 0, nil
	}
	return db.remarkCorroboratedPG(ctx)
}

// CanonicalizeSightingSubjects rewrites stored sightings.subject values onto
// the ledger keying convention (see normalizeSubject): lowercase sha256,
// canonical version-less purl_base. Rows whose canonical spelling collides
// with an existing (source, subject) row are merged into it (the older row
// wins, preserving its first_seen). Idempotent; dryRun only reports.
// Postgres-only, like CanonicalizePURLBases. Returns rows rewritten.
func (db *DB) CanonicalizeSightingSubjects(ctx context.Context, dryRun bool) (int64, error) {
	if db.pool != nil {
		return db.canonicalizeSightingSubjectsPG(ctx, dryRun)
	}
	return 0, nil
}

// RecomputeCanonicalSHA256 recalculates canonical_sha256 for all analyzed
// samples using SQL-side JSON_TABLE, avoiding the need to fetch cleave_result
// blobs into Go. Returns the number of rows updated.
func (db *DB) RecomputeCanonicalSHA256(ctx context.Context) (int64, error) {
	var n int64
	var err error
	if db.pool != nil {
		n, err = db.recomputeCanonicalSHA256PG(ctx)
	} else {
		n, err = db.recomputeCanonicalSHA256SQLite(ctx)
	}
	if err == nil && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// FeedQuery specifies filters for paginated feed queries.
type FeedQuery struct {
	Source     string   // "forager" or "upload" ("harvest" matches legacy rows)
	Label      string   // "bad", "good", "unknown", or "" (match any)
	OrderBy    string   // "mtime" (default), "created_at", or "analyzed_at"
	Formula    string   // optional: filter by exact cleave chemical formula
	Search     string   // optional free-text: case-insensitive filename substring OR exact sha256 OR exact package name
	Feeds      []string // optional: filter by feed column values
	Ecosystems []string // optional: filter by ecosystem column values
	Domains    []string // optional: filter by domain column values
	// PURLBase restricts the feed to one package identity: an exact match on
	// the indexed samples.purl_base column (the version-less canonical PURL,
	// e.g. "pkg:npm/lodash"). PURLVersion, when also set, pins the exact
	// release (samples.version). Both are exact equality — callers pass an
	// already-canonicalized value (see pkgparse.CanonicalizePURL /
	// VersionlessPURL); an empty field matches everything.
	PURLBase    string
	PURLVersion string
	// ClaimName / ClaimSigner restrict the feed to samples some identity
	// claim — registry or analyzer, via the asset_claims view — asserts to
	// carry this name / signer (exact equality, both view branches indexed).
	// ClaimSigner alone lists everything by one signer; with ClaimName it
	// pins the (name, voucher) pair a version-timeline UI groups by.
	ClaimName   string
	ClaimSigner string
	// Since / Until bound the feed to a half-open created_at window,
	// [Since, Until) — the column the feed's newest-first ordering already
	// walks, so a bounded query is an ordered seek inside the same indexes an
	// unbounded one uses rather than a filter over the whole class. Either
	// bound may be left zero for an open end; both zero leaves the window out
	// of the query entirely. A window makes the row cap a page size rather
	// than a horizon: a caller wanting a whole period pages through it with
	// Until walked down to the oldest row it has seen.
	Since         time.Time
	Until         time.Time
	LitmusClasses []int // optional: filter by litmus_result class values
	RequireLitmus bool  // require any litmus_result without filtering by class
	Corroborated  bool  // only samples cited by an external threat feed (samples.corroborated)
	TopLevelOnly  bool  // only samples that appear in no archive: parent = '' AND no parented sample_locations row (children may have multiple parents; the locations ledger is the authority)
	Offset        int   // pagination offset
	Limit         int   // page size (clamped to 1–1000)
	// CriticalLevel pins the hostile/suspicious cutoff used when deriving
	// criticality from a v6 envelope's `ml.l` (see LitmusClasses). Callers
	// set it to their own consumer-side definition so the class derivation
	// stays consistent across repos; a zero (unset) value falls back to the
	// package default [CriticalLevel].
	CriticalLevel int
}

// FeedSamples returns analyzed samples matching the query, newest first.
func (db *DB) FeedSamples(ctx context.Context, q *FeedQuery) ([]*Sample, error) {
	q.clamp()
	if db.pool != nil {
		return db.feedSamplesPG(ctx, q)
	}
	return db.feedSamplesSQLite(ctx, q)
}

// FeedSamplesCount returns the total number of samples matching the query.
func (db *DB) FeedSamplesCount(ctx context.Context, q *FeedQuery) (int, error) {
	if db.pool != nil {
		return db.feedSamplesCountPG(ctx, q)
	}
	return db.feedSamplesCountSQLite(ctx, q)
}

// FeedSources returns distinct feed values for samples matching source and label.
func (db *DB) FeedSources(ctx context.Context, source, label string) ([]string, error) {
	if db.pool != nil {
		return db.feedSourcesPG(ctx, source, label)
	}
	return db.feedSourcesSQLite(ctx, source, label)
}

// FeedEcosystems returns distinct ecosystem values for samples matching
// source and label. Pass source="" to span all sources (legacy "harvest"
// rows + new "forager" rows + manual uploads). A non-zero since restricts
// the result to ecosystems with at least one sample created at or after
// that time; a zero since spans all history.
//
// Scoped to the FEED's population, not to samples at large: only ecosystems
// with a top-level, analyzed sample are returned, because this backs the feed's
// ecosystem dropdown and anything else is a choice that renders an empty page.
// That scoping is also what lets the query use an index instead of reading the
// table — see feedEcosystemsPG. Use DistinctEcosystems for every stored value.
func (db *DB) FeedEcosystems(ctx context.Context, source, label string, since time.Time) ([]string, error) {
	if db.pool != nil {
		return db.feedEcosystemsPG(ctx, source, label, since)
	}
	return db.feedEcosystemsSQLite(ctx, source, label, since)
}

// DistinctEcosystems returns every distinct non-empty ecosystem value
// currently stored across the samples and sample_locations tables. The
// ecosystem-normalization repair uses it to find legacy values that need
// remapping; it is not filtered by source or recency on purpose.
func (db *DB) DistinctEcosystems(ctx context.Context) ([]string, error) {
	if db.pool != nil {
		return db.distinctEcosystemsPG(ctx)
	}
	return db.distinctEcosystemsSQLite(ctx)
}

// FileTypesMissingEcosystem returns the distinct samples.file_type values
// carried by rows whose ecosystem column is empty, with the row count for
// each. It finds the population SetEcosystemFromFileType can repair: a
// hash-corpus sample (MalwareBazaar, tria.ge, …) arrives with no registry to
// name, so before the file-type half of pkgparse's table existed its ecosystem
// was written empty and no value→value remap could ever fill it in. Analysis
// has since typed the bytes, and that type is the missing answer.
func (db *DB) FileTypesMissingEcosystem(ctx context.Context) (map[string]int, error) {
	if db.pool != nil {
		return db.fileTypesMissingEcosystemPG(ctx)
	}
	return db.fileTypesMissingEcosystemSQLite(ctx)
}

// SetEcosystemFromFileType fills in the ecosystem of rows that have none,
// per mapping (file_type → ecosystem), and returns the total rows changed.
// Rows that already carry an ecosystem are never touched: this repairs the
// empty column, it does not overrule a registry. sample_locations rows for the
// same sha256 are brought along so the two tables keep agreeing.
//
// Callers should omit mapping entries with an empty ecosystem — there is
// nothing to write for a file type that names no platform. An empty mapping is
// a no-op.
func (db *DB) SetEcosystemFromFileType(ctx context.Context, mapping map[string]string) (int64, error) {
	if len(mapping) == 0 {
		return 0, nil
	}
	if db.pool != nil {
		n, err := db.setEcosystemFromFileTypePG(ctx, mapping)
		if err == nil && n > 0 {
			db.flushLookups()
		}
		return n, err
	}
	n, err := db.setEcosystemFromFileTypeSQLite(ctx, mapping)
	if err == nil && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// UpdateEcosystems remaps stored ecosystem values per mapping (old → new),
// across both the samples and sample_locations tables, returning the total
// rows changed. A new value of "" clears the column — how labels that are no
// longer recognized runtimes (feed names, junk classifiers) are dropped.
//
// The whole remap runs as one statement per table rather than one per
// distinct value. That matters at scale: sample_locations has no index on
// ecosystem, so a per-value loop would seq-scan the (multi-million-row)
// table once for every value being rewritten. Callers should omit no-op
// entries (value mapping to itself); an empty mapping is a no-op.
func (db *DB) UpdateEcosystems(ctx context.Context, mapping map[string]string) (int64, error) {
	if len(mapping) == 0 {
		return 0, nil
	}
	if db.pool != nil {
		n, err := db.updateEcosystemsPG(ctx, mapping)
		if err == nil && n > 0 {
			db.flushLookups()
		}
		return n, err
	}
	n, err := db.updateEcosystemsSQLite(ctx, mapping)
	if err == nil && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// sortedKeys returns m's keys in sorted order, so the generated SQL and its
// bound parameters are deterministic (stable logs, reproducible tests).
func sortedKeys(m map[string]string) []string {
	return slices.Sorted(maps.Keys(m))
}

// FeedDomains returns distinct domain values (eTLD+1 of where bytes were
// fetched from) for samples matching source and label. Pass source=""
// to span all sources.
func (db *DB) FeedDomains(ctx context.Context, source, label string) ([]string, error) {
	if db.pool != nil {
		return db.feedDomainsPG(ctx, source, label)
	}
	return db.feedDomainsSQLite(ctx, source, label)
}

func (q *FeedQuery) clamp() {
	if q.Limit < 1 {
		q.Limit = 1
	}
	if q.Limit > 1000 {
		q.Limit = 1000
	}
	if q.Offset < 0 {
		q.Offset = 0
	}
}

// criticalLevel resolves the hostile/suspicious cutoff for deriving criticality
// from a v6 litmus envelope's `ml.l`. A caller-pinned [FeedQuery.CriticalLevel]
// wins so the derivation matches its definition of hostile; an unset (zero)
// value falls back to the package default [CriticalLevel].
func (q *FeedQuery) criticalLevel() int {
	if q.CriticalLevel > 0 {
		return q.CriticalLevel
	}
	return CriticalLevel
}

// requireLitmus reports whether the feed query can be restricted to rows with a
// non-null litmus_result. It is true when the caller asked for it explicitly
// (RequireLitmus) and, additionally, whenever the criticality filter selects
// only non-benign classes: the class derivation maps a null litmus_result to
// class 0 (benign), so a LitmusClasses set that excludes 0 can never match a
// null-litmus row. Adding the predicate is therefore result-preserving, and it
// lets both the sample and count queries use idx_samples_eco_top_created (whose
// partial predicate includes litmus_result IS NOT NULL) instead of falling back
// to a heap recheck.
func (q *FeedQuery) requireLitmus() bool {
	if q.RequireLitmus {
		return true
	}
	if len(q.LitmusClasses) == 0 {
		return false
	}
	return !slices.Contains(q.LitmusClasses, 0)
}

// feedArrayFilter builds one of the feed's "match this array parameter, or match
// everything when the caller passed none" predicates: the guard reads the array's
// cardinality, so an empty or NULL parameter disables the filter.
//
// The array form (`= ANY($n)`) cannot be walked in index order. The planner has to
// assume the array may match several disjoint ranges, so an index whose leading
// column is this one cannot promise the feed's created_at ordering and a Sort is
// stacked on top of it. Measured on the replica 2026-08-24, both filters that
// matter here paid for that: the benign class view sorted 4.04M rows to return 100
// (cost 13,188,888 -> 323 scalar), and an ecosystem-filtered view sorted ~50k rows,
// 231ms and 34,925 buffers against 24.6ms and 3,240 scalar — and the sorting plan
// needed parallel workers to reach even that, which prism does not get (setup.sh
// pins max_parallel_workers_per_gather=0 on the reader role).
//
// One value is the common case, not a corner: prism passes exactly one ecosystem
// and one domain (it builds []string{args.ecosystem}), and every criticality its
// dropdown offers — benign, suspicious, hostile — is a single class. The ANY form
// stays for the multi-value cases that genuinely need it, such as the
// parseCritExpr ranges (">=1").
//
// The single value is read back out of the same parameter by subscript rather than
// inlined as a literal: it keeps user-derived values bound (never interpolated),
// and it keeps the parameter referenced, which the guard requires anyway — a
// conditionally-referenced parameter dangles untyped and Postgres rejects it
// (SQLSTATE 42P18). Verified to plan identically to an inlined constant.
func feedArrayFilter(expr, param, cast string, n int) string {
	typed := param + cast
	guard := "coalesce(cardinality(" + typed + "), 0) = 0 OR "
	if n == 1 {
		return "(" + guard + expr + " = (" + typed + ")[1])"
	}
	return "(" + guard + expr + " = ANY(" + param + "))"
}

// createdWindowPG renders the [Since, Until) bound as SQL fragments and their
// arguments, numbering placeholders from next. It returns nothing at all when
// neither bound is set, which is the point: an always-present range qual
// spelled to match everything (a NULL guard, or sentinel timestamps at the
// extremes of the representable range) is still a range qual, and a generic
// plan — which cannot see that the bounds are open — costs it at Postgres's
// default range selectivity and can pick a different plan for every unbounded
// caller. Leaving the clause out keeps the unwindowed query byte-identical to
// what it has always been, and gives the windowed one a prepared statement of
// its own, planned for its own shape.
func (q *FeedQuery) createdWindowPG(next int) (clause string, args []any) {
	var b strings.Builder
	args = make([]any, 0, 2)
	if !q.Since.IsZero() {
		fmt.Fprintf(&b, " AND created_at >= $%d", next+len(args))
		args = append(args, q.Since)
	}
	if !q.Until.IsZero() {
		fmt.Fprintf(&b, " AND created_at < $%d", next+len(args))
		args = append(args, q.Until)
	}
	return b.String(), args
}

// feedClassFilter matches a sample's criticality class against the class array
// bound to param. The expression side is feedClassExpr, so a non-default cutoff
// compares the inline re-derivation rather than the litmus_class column.
//
//nolint:unparam // param is always "$5" today, and stays a parameter on purpose: it keeps each placeholder written beside the query in pg.go that binds it, rather than hidden in a constant here where a reordered SELECT would silently mismatch. feedFeedsFilter, feedEcosystemsFilter and feedDomainsFilter are the same shape with fixed "$3"/"$4"/"$9"; dropping it from this one alone would break that symmetry for a linter's benefit.
func (q *FeedQuery) feedClassFilter(param string) string {
	return feedArrayFilter(q.feedClassExpr(), param, "::int[]", len(q.LitmusClasses))
}

// feedFeedsFilter matches samples against the feed-name array bound to param.
func (q *FeedQuery) feedFeedsFilter(param string) string {
	return feedArrayFilter("feed", param, "::text[]", len(q.Feeds))
}

// feedEcosystemsFilter matches samples against the ecosystem array bound to param.
func (q *FeedQuery) feedEcosystemsFilter(param string) string {
	return feedArrayFilter("ecosystem", param, "::text[]", len(q.Ecosystems))
}

// feedDomainsFilter matches samples against the domain array bound to param.
func (q *FeedQuery) feedDomainsFilter(param string) string {
	return feedArrayFilter("domain", param, "::text[]", len(q.Domains))
}

// litmusClassSQL renders the criticality ladder (0=benign, 1=suspicious,
// 2=hostile, NULL=unstated) over an ALREADY-PARSED level. It is the one
// spelling of the ladder every Postgres caller shares — the derive trigger,
// feedClassExpr, workflowSamplesPG and backfillLitmusClassPG — so that
// changing the bands is one edit and none of them can drift.
//
// envelope is the litmus_result expression and lvl the level expression to read
// it through (the samples.lvl column, or NEW.lvl inside the trigger). The
// SPLIT IS THE POINT: exactly one place in this package parses an envelope for
// a level, and everything downstream compares integers. Five copies of the
// parse is how a nested {ml, llm} envelope came to be read as level-less by
// four readers and correctly by the fifth.
//
// A missing level yields NULL, not hostile — see [ClassUnknown]. Callers
// storing this into samples.litmus_class must therefore not use
// `litmus_class IS NULL` as a work queue: NULL is a valid final value.
//
// The cutoff is an int from trusted config, inlined as a literal rather than a
// bound parameter: a conditionally-referenced parameter would dangle untyped
// when a caller takes the column path instead, which Postgres rejects
// (SQLSTATE 42P18).
func litmusClassSQL(envelope, lvl string, cutoff int) string {
	return `COALESCE(
				(` + envelope + `->>'class')::int,
				CASE
					WHEN ` + envelope + ` IS NULL THEN 0
					WHEN ` + lvl + ` IS NULL THEN NULL
					WHEN ` + lvl + ` < 0 THEN 0
					WHEN ` + lvl + ` <= ` + strconv.Itoa(cutoff) + ` THEN 2
					WHEN ` + lvl + ` <= ` + strconv.Itoa(SuspiciousCeiling) + ` THEN 1
					ELSE 0
				END)`
}

// feedClassExpr returns the SQL expression that yields a sample's criticality
// class for the feed's class filter. When the query's cutoff is the default
// CriticalLevel it returns the trigger-maintained litmus_class column, which
// idx_samples_eco_class_created can index — turning a rare class in a large
// ecosystem from a per-row JSONB scan into an ordered seek. A non-default
// [FeedQuery.CriticalLevel] re-derives the class inline, because litmus_class is
// pinned to CriticalLevel and cannot answer a different cutoff.
//
// The inline path reads samples.lvl rather than re-parsing litmus_result: the
// column is filled by the same trigger that maintains litmus_class and its
// backfill drained on 2026-09-02, so it answers for every stored envelope —
// including the archived {ml, llm} shape this expression used to misread as
// having no level at all.
func (q *FeedQuery) feedClassExpr() string {
	if q.criticalLevel() == CriticalLevel {
		return "litmus_class"
	}
	return litmusClassSQL("litmus_result", "lvl", q.criticalLevel())
}

// likeEscaper neutralizes the LIKE wildcards (% and _) and the escape
// character itself so a free-text term matches literally. Pair with
// `ESCAPE '\'` in the SQL.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// searchTerm normalizes [FeedQuery.Search] for the feed predicate: lowercased
// so an exact sha256 matches the lowercase-stored column (filename matching is
// case-insensitive regardless), with LIKE metacharacters escaped so the term
// is a literal substring in the filename ILIKE rather than a wildcard pattern.
// The same escaped value backs the `sha256 = $n` equality: a valid sha256 is
// 64 hex chars, which contain no LIKE metacharacters, so escaping never alters
// a value that could match. Empty Search yields "", which the SQL guards read
// as "match everything".
func (q *FeedQuery) searchTerm() string {
	if q.Search == "" {
		return ""
	}
	return likeEscaper.Replace(strings.ToLower(q.Search))
}

// packageTerm normalizes [FeedQuery.Search] for the exact package-name disjunct
// of the feed predicate. It is lowercased — registry names in the ecosystems
// that matter (npm, pypi, …) are lowercase-normalized, and callers lowercase the
// box term too — but, unlike [searchTerm], it is NOT LIKE-escaped: it backs a
// `package = $n` equality against the indexed package column, not a LIKE
// pattern, so escaping would corrupt the common names that carry '_' (e.g.
// python_dateutil). This turns a bare package name typed into the search box
// into an indexed exact hit even when the filename embeds no such substring
// (e.g. "xz-utils" against xz-5.6.1.tar.gz). Empty Search yields "".
func (q *FeedQuery) packageTerm() string {
	if q.Search == "" {
		return ""
	}
	return strings.ToLower(q.Search)
}

// sortBy returns the full ORDER BY direction clause for the configured
// column, including the right NULLS placement so the planner can use the
// matching partial index as an ordered scan rather than falling back to a
// top-N heapsort. The column-specific NULLS clauses match the indexes
// created in pg.go (mtime and analyzed_at are nullable, so they sort NULLS LAST;
// the created_at indexes do not — and don't need to since the column is
// NOT NULL).
func (q *FeedQuery) sortBy() string {
	switch q.OrderBy {
	case "created_at":
		// created_at is NOT NULL, so a NULLS clause is redundant and
		// would prevent the planner from using DESC indexes (which
		// default to NULLS FIRST for DESC). Omit it.
		return "created_at DESC"
	case "analyzed_at":
		return "analyzed_at DESC NULLS LAST"
	default:
		return "mtime DESC NULLS LAST"
	}
}

// SightingClaim is what a source is actually asserting.
//
// Named for its table because Claim in this package is already an identity
// assertion about bytes. Sources disagree about how strong a statement they are
// making, and the ledger used to flatten it: a malware feed naming a typosquat
// and a capability scanner noting that a deployment skill can reach the shell
// both arrived as one undifferentiated row, and both counted toward
// corroboration.
type SightingClaim string

const (
	// ClaimMalicious means the subject is malware. The default, because it is
	// what every row written before this column existed meant.
	ClaimMalicious SightingClaim = "malicious"
	// ClaimSuspicious means a source flagged it without committing to malice.
	// Never sufficient on its own.
	ClaimSuspicious SightingClaim = "suspicious"
	// ClaimVulnerable means a security defect in the versions named by
	// Affected. The package is legitimate; some releases are not. Not malware,
	// and must never be counted as it.
	ClaimVulnerable SightingClaim = "vulnerable"
)

// A Sighting is one source's claim about one subject, as the source made it:
// an outside threat feed, scanner, blog or advisory cited it.
//
// Subject is either a lowercase-hex sha256 or a PURL. For a PURL the canonical
// form is the VERSION-LESS purl_base (pkg:npm/lodash, not pkg:npm/lodash@1.2.3):
// it is what samples.purl_base holds and what prism queries, so both the
// corroborated-flag match and SightingsFor are clean exact-equality lookups. A
// source that flagged specific versions names them in Affected, never in
// Subject. The zero value is a harmless no-op that AddSightings skips.
//
// The two timestamps answer different questions and must not be conflated.
// PublishedAt is the SOURCE's date and is zero for the many feeds that publish
// none — an undated blocklist knows nothing about when an entry appeared.
// FirstSeen is when the claim entered OUR world, which for those feeds is the
// only date that exists, and is what "reported in the last 48 hours" means.
type Sighting struct {
	// FirstSeen is when the claim entered our world. Set by the store; a
	// writer cannot backdate it, except that a source's first BULK import is
	// backdated rather than stamped now — see AddSightings. Ignored on write.
	FirstSeen time.Time
	// PublishedAt is when the source says it published the claim. Zero when
	// the source publishes no date, which is most blocklists.
	PublishedAt time.Time
	Source      string // 'aikido','osv','socket','clamav','cyclotron:bleepingcomputer'
	// Relayer is the component that wrote this copy of the source's claim
	// (forager, gauntlet, cyclotron, ...). It is provenance, not a voice:
	// corroboration counts Source/Operator and never Relayer.
	Relayer string
	// Operator is the body of evidence the source speaks for. Two sources
	// sharing one are ONE voice: osv.dev and the OSSF malicious-packages
	// project publish the same corpus, and counting them separately is how a
	// single opinion becomes "independently corroborated". Defaults to Source
	// when a writer supplies none.
	Operator string
	Subject  string // a sha256, or a version-less PURL (purl_base)
	// Affected is the version constraint as the source wrote it; empty means
	// the subject as a whole. Part of the key, because one source can make two
	// separate claims about one package — ossf carries one report for
	// the @whalent/agent package has one for 0.3.230-0.3.302 and another for
	// 0.3.358 — and a key
	// without it silently keeps whichever was written last.
	Affected string
	URL      string // advisory / blog / report link (optional)
	Note     string // source's own words: 'malware','MAL-2024-1234' (optional)
	// FileName is what the artifact was called where this source saw it.
	// Evidence, never identity: the same payload reaches a malware repository
	// under a hundred names, and building a subject from one of them is what
	// put 1,050 unmatchable rows in this table.
	FileName string
	// Handle is the source's opaque retrieval identifier, when fetching the
	// artifact requires more than its digest or package coordinates. It is a
	// retrieval hint, never identity, and is empty for nearly every source.
	Handle string
	Claim  SightingClaim
	// Basis is how the source arrived at this claim, as the producer's source
	// definition judged it at the moment of writing.
	//
	// Stamped by the writer for the same reason Operator is: the judgement
	// belongs beside the source definition it is a judgement about, and that
	// definition lives in a module hopper does not — and must not — depend on.
	// A copy of it here would be a second opinion that drifts, which is exactly
	// what TrustedBadSources was.
	//
	// It is the source's basis AS OF the write. A source reclassified later
	// keeps the old value until its next snapshot re-pushes, which is the same
	// staleness Operator already accepts and heals the same way. Empty reads as
	// [BasisPredicted]; see [Basis.Firsthand].
	Basis Basis
}

// RecentAcquisitionSightings returns recent claims that can seed artifact
// acquisition. It deliberately returns evidence, not download instructions:
// Hopper stores the neutral ledger while its caller decides how a subject is
// resolved and fetched.
//
// Deprecated: this is the windowed selector that lost the 2026-09-07 Shai-Hulud
// reactivation. A caller polling it sees only claims younger than the window it
// happens to pass, so a claim that lands while no pass is running is never
// offered again by anything. Use [DB.UnattemptedSightings] and
// [DB.MarkSightingsAttempted], which ask what has never been tried instead of
// what is recent. Retained only until forager's acquisition loop is deployed.
func (db *DB) RecentAcquisitionSightings(ctx context.Context, since time.Time) ([]Sighting, error) {
	if db.pool != nil {
		return db.recentAcquisitionSightingsPG(ctx, since)
	}
	return db.recentAcquisitionSightingsSQLite(ctx, since)
}

// UnattemptedSightings returns up to limit claims no consumer has yet tried to
// acquire, newest first.
//
// Newest first is the point. A claim minutes old names an artifact its registry
// is probably still serving; one from last year names bytes that have most
// likely been withdrawn. Oldest-first would put every fresh citation behind the
// whole historical backlog, which is exactly how the sighted claim tier used to
// behave and is the failure this selector exists to prevent.
//
// There is no time window and no notion of "due". A claim is offered until it
// has been attempted, then never again. That makes a missed poll, a crash or a
// restart cost latency rather than the claim itself -- the property the windowed
// selector did not have.
//
// Only malicious and suspicious claims are offered: a vulnerability names a
// defect in working software, and fetching every advised release would fill the
// corpus with clean packages.
// source, when non-empty, restricts the read to one feed's claims.
//
// That is what makes a fast lane possible. A caller that has just synced one
// source wants the claims IT wrote, now, and asking for the queue head instead
// would hand back whatever else happens to be newest. Filtering in the caller
// cannot substitute: the read is a bounded LIMIT off the head, so a pass that
// discards most of what it reads simply re-reads the same rows next time.
func (db *DB) UnattemptedSightings(ctx context.Context, limit int, source string) ([]Sighting, error) {
	if limit <= 0 {
		return nil, nil
	}
	if db.pool != nil {
		return db.unattemptedSightingsPG(ctx, limit, source)
	}
	return db.unattemptedSightingsSQLite(ctx, limit, source)
}

// OldestUnattemptedSighting returns the age of the longest-waiting live claim
// nothing has tried to acquire, and false when there is none.
//
// Hash-only claims count only when Hopper can produce their sample bytes,
// using the same availability predicate as KnownSHA256. A citation without
// bytes is not an investigation backlog. Package claims still count before
// acquisition, since a registry can withdraw the named release while it waits.
//
// Live claims only: a backfilled claim's first_seen is the source's date or the
// epoch, which measures the source's history rather than our wait. See
// liveAcquirableSQL.
//
// Walk idx_sightings_live_age from the oldest end, probing sample availability
// by SHA until a qualifying claim is found. Do not sort or count the backlog
// on each metrics collect.
func (db *DB) OldestUnattemptedSighting(ctx context.Context) (time.Duration, bool, error) {
	if db.pool == nil {
		return 0, false, nil
	}
	var oldest *time.Time
	err := db.pool.QueryRow(ctx,
		`SELECT min(first_seen) FROM sightings WHERE `+liveAcquirableSQL+`
		 AND (subject LIKE 'pkg:%' OR EXISTS (
		       SELECT 1 FROM samples s WHERE s.sha256 = sightings.subject`+knownRetrievableSQL+`))`).Scan(&oldest)
	if err != nil {
		return 0, false, fmt.Errorf("hopper: oldest unattempted sighting: %w", err)
	}
	if oldest == nil {
		return 0, false, nil
	}
	return time.Since(*oldest), true, nil
}

// AcquisitionProvider is one service artifacts are fetched from, and how much
// un-attempted work is waiting for it.
type AcquisitionProvider struct {
	// Provider is the registry a package would come from (npm, pypi, cargo), or
	// for a digest the corpus that holds the bytes (triage, bazaar, virustotal).
	Provider string
	Queued   int
}

// AcquisitionProviders lists the services with un-attempted claims waiting,
// busiest first.
//
// The basis for draining each one separately. A single queue ordered by date
// gives every turn to whichever provider publishes most often, however much work
// the others have: measured 2026-09-08, 441,728 npm claims sat behind triage and
// bazaar digests that were merely more recent, and the next 300 claims at the
// head held no package coordinate at all. npm's gate would have drained its
// backlog in five days.
//
// The providers do not compete for anything. Each has its own request gate, so
// npm fetching at 60 packages a minute takes nothing away from a digest corpus
// fetching at two.
func (db *DB) AcquisitionProviders(ctx context.Context) ([]AcquisitionProvider, error) {
	if db.pool != nil {
		return db.acquisitionProvidersPG(ctx)
	}
	return db.acquisitionProvidersSQLite(ctx)
}

// UnattemptedForProvider returns one provider's un-attempted claims, newest
// event first. See [DB.UnattemptedSightings] for what "newest" means here.
func (db *DB) UnattemptedForProvider(ctx context.Context, provider string, limit int) ([]Sighting, error) {
	if limit <= 0 || provider == "" {
		return nil, nil
	}
	if db.pool != nil {
		return db.unattemptedForProviderPG(ctx, provider, limit)
	}
	return db.unattemptedForProviderSQLite(ctx, provider, limit)
}

// OldestUnattemptedForProvider returns one provider's longest-waiting live
// claims, oldest first.
//
// The mirror of [DB.UnattemptedForProvider], and the reason both exist. Newest
// first is right for a fresh citation: it names an artifact a registry may still
// be serving, so acting on it soon is the whole point. But newest-first as the
// ONLY rule starves the tail whenever claims arrive faster than they drain, and
// that is the normal condition here -- measured 2026-09-08, arrivals ran 95 to
// 508 an hour against a drain of about 100, and on 2026-09-25 live claims from
// July were still waiting behind everything that arrived since. A caller
// reserves part of each provider's batch for this, so the tail drains at a
// guaranteed rate whatever the feeds are doing.
//
// Live claims only, by when they reached us (see liveAcquirableSQL). Oldest
// first over every claim would begin with 454k backfilled ones dated 1970 or
// years back, and spend the reserve on history for years before reaching a
// claim that is merely late.
func (db *DB) OldestUnattemptedForProvider(ctx context.Context, provider string, limit int) ([]Sighting, error) {
	if limit <= 0 || provider == "" {
		return nil, nil
	}
	if db.pool != nil {
		return db.oldestUnattemptedForProviderPG(ctx, provider, limit)
	}
	return db.oldestUnattemptedForProviderSQLite(ctx, provider, limit)
}

// MarkSightingsAttempted stamps attempted_at on each claim, so it is never
// offered again.
//
// Called whatever the attempt produced. A claim whose artifact could not be
// fetched -- withdrawn, never mirrored, a range we cannot resolve -- is a fact
// about the world, not work to retry, and leaving it un-stamped would make the
// queue re-offer it forever while newer claims waited behind it. What went wrong
// belongs in the caller's log; the queue only needs to know it is done.
//
// Keyed on the full primary key (source, subject, affected) because one subject
// can carry several claims from one source and they are attempted separately.
func (db *DB) MarkSightingsAttempted(ctx context.Context, sightings []Sighting) error {
	if len(sightings) == 0 {
		return nil
	}
	if db.pool != nil {
		return db.markSightingsAttemptedPG(ctx, sightings)
	}
	return db.markSightingsAttemptedSQLite(ctx, sightings)
}

// TryClaimSightingAcquisition acquires a durable lease for one caller-defined
// artifact target. Completed targets are never reclaimed; failed or abandoned
// targets become eligible when their next-attempt time arrives.
func (db *DB) TryClaimSightingAcquisition(ctx context.Context, target string, lease time.Duration) (bool, error) {
	target = strings.TrimSpace(target)
	if target == "" || lease <= 0 {
		return false, nil
	}
	if db.pool != nil {
		return db.tryClaimSightingAcquisitionPG(ctx, target, lease)
	}
	return db.tryClaimSightingAcquisitionSQLite(ctx, target, lease)
}

// FinishSightingAcquisition records an acquisition outcome. acquired makes the
// target terminal; otherwise retryAfter schedules the next bounded attempt.
func (db *DB) FinishSightingAcquisition(ctx context.Context, target string, acquired bool, retryAfter time.Duration, lastError string) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}
	if retryAfter < 0 {
		retryAfter = 0
	}
	// Operational errors belong in logs, not as unbounded database payloads.
	const maxAcquisitionError = 2000
	if len(lastError) > maxAcquisitionError {
		lastError = lastError[:maxAcquisitionError]
	}
	if db.pool != nil {
		return db.finishSightingAcquisitionPG(ctx, target, acquired, retryAfter, lastError)
	}
	return db.finishSightingAcquisitionSQLite(ctx, target, acquired, retryAfter, lastError)
}

// sightingFamilies maps sighting sources that repackage a shared upstream
// corpus to one family name, so corroboration counts distinct evidence, not
// distinct mirrors. Measured 2026-07: ghsa and supplychain
// (supplychainattack.org, curated "predominantly from the GitHub Advisory
// Database" per its own description) shared 131 of supplychain's 145
// subjects; OSV.dev's MAL- records ARE the OSSF malicious-packages corpus.
// aikido and ossf overlap on 41 subjects but have distinct pipelines — kept
// separate for now; re-measure if aikido corroborations look inflated.
var sightingFamilies = map[string]string{
	"ghsa":        "github-advisories",
	"supplychain": "github-advisories",
	"osv":         "ossf-malpkgs",
	"ossf":        "ossf-malpkgs",
}

// SightingFamily returns the evidence family a sighting source belongs to.
//
// Superseded by Sighting.Operator, which arrives with the claim from the source
// that made it rather than from a table here that has to be kept in step with
// one somewhere else. Retained to default the column for writers that supply no
// operator, and for promoter until it reads the column; delete both when it
// does.
// Sources without a mapping are their own family (including per-feed
// "cyclotron:<url>" sources and "clamav"). Promotion rules that require N
// independent sources must count distinct families, not distinct sources —
// two mirrors of the same advisory database are one piece of evidence.
func SightingFamily(source string) string {
	if fam, ok := sightingFamilies[source]; ok {
		return fam
	}
	return source
}

// valid reports whether the sighting carries the minimum to be stored: a source
// and a subject that is a sha256 or a PURL. Callers should normalize a sha256 to
// lowercase before this; a PURL is matched by its "pkg:" prefix.
func (s *Sighting) valid() bool {
	if s.Source == "" || s.Subject == "" {
		return false
	}
	return isSHA256Hex(s.Subject) || strings.HasPrefix(s.Subject, "pkg:")
}

// normalizeSubject folds a sighting subject onto the ledger's keying
// convention so every consumer's exact-equality join (corroborated flag,
// SightingsFor, promoter's family counting, the sha-cited sweep) hits:
// sha256 subjects lowercase, PURL subjects on the canonical version-less
// purl_base spelling — the same normalization samples.purl_base carries
// (pkgparse.CanonicalizePURL + VersionlessPURL). AddSightings preserves a
// version supplied in Subject by moving it to Affected before calling this;
// producers that already separate identity and scope can set Affected directly.
// Anything else is passed through for valid() to reject.
//
// A PURL whose name component is itself a sha256 is folded back to the bare
// digest. Hash corpora cite BYTES, and a producer that pairs a digest with an
// ecosystem mints pkg:<eco>/<64 hex> without noticing — a 64-character hex
// string is a legal package name in every registry that takes free-form names,
// so nothing upstream refuses it. The result matches no package and no file:
// 1,050 such rows accumulated from bazaar and triage, 901 of them naming
// samples we hold, and 767 of those were convicted malware that then read as
// UNCORROBORATED to the queue whose job is overturning convictions.
//
// Coerced rather than rejected, deliberately. The citation is real and the
// digest is right there in the string; refusing it would discard evidence
// abuse.ch correctly reported. Because CanonicalizeSightingSubjects re-runs
// this over stored rows, teaching it the shape also repairs the existing ones
// in place — keeping each row's source, url and first_seen — rather than
// needing them deleted and re-fetched.
func normalizeSubject(subject string) string {
	subject = strings.TrimSpace(subject)
	if lower := strings.ToLower(subject); isSHA256Hex(lower) {
		return lower
	}
	if sha, ok := digestWearingAPURL(subject); ok {
		return sha
	}
	if canon := pkgparse.VersionlessPURL(pkgparse.CanonicalizePURL(subject)); canon != "" {
		return canon
	}
	return subject
}

// digestWearingAPURL reports the sha256 inside a purl whose name component is a
// digest, e.g. pkg:npm/<64 hex>. Any version, qualifier or subpath is ignored:
// the digest identifies the bytes and the rest is noise a producer added.
func digestWearingAPURL(subject string) (string, bool) {
	if !strings.HasPrefix(subject, "pkg:") {
		return "", false
	}
	name := subject[strings.LastIndex(subject, "/")+1:]
	if i := strings.IndexAny(name, "@?#"); i >= 0 {
		name = name[:i]
	}
	if lower := strings.ToLower(name); isSHA256Hex(lower) {
		return lower, true
	}
	return "", false
}

// splitSightingSubjects partitions ledger subjects into sha256 digests and
// purl_base keys. Mark-corroborated updates MUST hit each column separately:
// a single `sha256 = ANY(...) OR purl_base = ANY(...)` predicate forces a
// sequential scan of samples (tens of millions of rows), which blows the
// /v1/sightings timeout. PK / idx_samples_purl_base look-ups stay cheap.
func splitSightingSubjects(subs []string) (shas, purls []string) {
	for _, s := range subs {
		if isSHA256Hex(s) {
			shas = append(shas, s)
		} else {
			purls = append(purls, s)
		}
	}
	return shas, purls
}

// AddSightings idempotently upserts external-corroboration records and flips
// samples.corroborated true for any sample whose sha256 or purl_base a newly
// changed sighting matches. Subjects are normalized onto the ledger's keying
// convention first (see normalizeSubject), so producers may send whatever
// spelling they hold. Re-recording an unchanged sighting is a no-op (the
// delta-guarded upsert writes nothing), so a producer may safely re-push a whole
// feed snapshot on every poll. Invalid entries (missing source, or a subject
// that is neither a sha256 nor a PURL) are skipped. Returns the number of
// sightings inserted or updated.
// sightingSeedBatch is how many rows one source must contribute at once for its
// first appearance to count as a backlog import rather than as news.
//
// The number is standing in for a distinction we cannot observe directly: a
// list walk arrives in bulk, a per-hash lookup arrives one row at a time. Adopt
// a blocklist and its whole history lands in a single batch; look up one digest
// in VirusTotal and one row lands.
//
// The asymmetry is deliberate. Mistaking news for a backlog costs one batch of
// freshness on a source's very first walk; mistaking a backlog for news
// presented 103,825 rows as "reported in the last 48 hours" the day this ledger
// was last bulk-loaded. Err toward seeding.
const sightingSeedBatch = 25

// seedTimes decides which rows are a source's backlog rather than its news, and
// returns the timestamp each row should carry — zero meaning "stamp it now".
//
// Decided once for the whole call rather than inside the insert, because
// AddSightings writes in chunks: an EXISTS test evaluated per statement would
// see the source as unknown for the first chunk and known for the rest, and
// backdate exactly 5,000 rows of a 100,000-row import.
func (db *DB) seedTimes(ctx context.Context, s []Sighting) ([]time.Time, error) {
	bulk := map[string]int{}
	for i := range s {
		bulk[s[i].Source]++
	}
	seeding := make(map[string]bool, len(bulk))
	for source, n := range bulk {
		if n < sightingSeedBatch {
			continue
		}
		known, err := db.sightingSourceKnown(ctx, source)
		if err != nil {
			return nil, err
		}
		seeding[source] = !known
	}
	if len(seeding) == 0 {
		return make([]time.Time, len(s)), nil
	}
	out := make([]time.Time, len(s))
	for i := range s {
		if !seeding[s[i].Source] {
			continue
		}
		out[i] = backdated(s[i].PublishedAt)
	}
	return out, nil
}

// backdated is the first_seen a backfilled claim gets: what the source says,
// or the epoch. "This predates our records" is the honest answer when a backlog
// carries no dates of its own, and now() would be a lie that reads as a
// zero-day. liveAcquirableSQL recognises backfill by exactly this rule, so the
// two change together.
func backdated(published time.Time) time.Time {
	if published.IsZero() {
		return time.Unix(0, 0).UTC()
	}
	return published
}

// sightingSourceKnown reports whether the ledger already holds anything from a
// source.
func (db *DB) sightingSourceKnown(ctx context.Context, source string) (bool, error) {
	const q = `SELECT 1 FROM sightings WHERE source = $1 LIMIT 1`
	var one int
	if db.pool != nil {
		err := db.pool.QueryRow(ctx, q, source).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("hopper: sighting source lookup: %w", err)
		}
		return true, nil
	}
	err := db.lite.QueryRowContext(ctx, `SELECT 1 FROM sightings WHERE source = ? LIMIT 1`, source).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("hopper: sighting source lookup: %w", err)
	}
	return true, nil
}

func (db *DB) AddSightings(ctx context.Context, s []Sighting) (int, error) {
	return db.addSightings(ctx, s, false)
}

// AddSightingsBackfill is AddSightings for a source's initial historical walk.
// Every row is backdated to PublishedAt, or the epoch when the source supplied
// no date. It also moves an existing row's first_seen backward: point lookups
// can cite a source before its first full list walk, and must not make that
// source's entire backlog look new. The explicit mode survives producer-side
// batching; inferring a backfill independently for each batch makes only the
// first batch historical and presents the remainder as today's news.
func (db *DB) AddSightingsBackfill(ctx context.Context, s []Sighting) (int, error) {
	return db.addSightings(ctx, s, true)
}

// PrepareSightings applies the ledger's rules to sightings before they are
// stored, by either store: an exact versioned PURL scopes its claim to that
// version, subjects are normalized, an unscoped claim on pkg:pypi/litellm is
// refused, invalid rows are dropped, an unsaid claim is malicious, a source
// with no operator speaks for its own family, relayer defaults to the
// writer's name, and a repeated (source, subject, affected) keeps its first.
func PrepareSightings(s []Sighting, relayer string) ([]Sighting, error) {
	// Dedupe by the full key within the batch — first occurrence wins.
	// Producers naturally repeat it (two versions of one package share a
	// purl_base; normalization can collapse two spellings into one subject),
	// and Postgres rejects an upsert that touches the same row twice
	// (SQLSTATE 21000).
	seen := make(map[[3]string]struct{}, len(s))
	valid := s[:0:0]
	for i := range s {
		x := s[i]
		if x.Relayer == "" {
			x.Relayer = relayer
		}
		// A producer may supply an exact versioned PURL directly. The ledger
		// keys package identity on its version-less base, so preserve the
		// version as the claim scope before normalizeSubject removes it. Writers
		// that already supplied Affected remain authoritative.
		if x.Affected == "" && strings.HasPrefix(strings.TrimSpace(x.Subject), "pkg:") {
			if version := pkgparse.PURLVersion(pkgparse.CanonicalizePURL(x.Subject)); version != "" {
				x.Affected = version
			}
		}
		x.Subject = normalizeSubject(x.Subject)
		scope := strings.TrimSpace(x.Affected)
		if x.Subject == "pkg:pypi/litellm" && (scope == "" || scope == AllVersions) {
			return nil, fmt.Errorf("%w: source=%q relayer=%q", ErrUnscopedLiteLLM, x.Source, x.Relayer)
		}
		if !x.valid() {
			continue
		}
		// Defaults that keep a writer from having to know about columns it
		// does not care about: an unsaid claim is the malicious one every row
		// meant before the column existed, and a source with no stated
		// operator speaks only for itself.
		switch x.Claim {
		case ClaimSuspicious, ClaimVulnerable:
			// as stated
		default:
			// Empty, or a word this package does not recognise. Malicious is
			// what every row written before the column existed meant, and a
			// claim we cannot read is not a licence to invent a weaker one.
			x.Claim = ClaimMalicious
		}
		if x.Operator == "" {
			x.Operator = SightingFamily(x.Source)
		}
		key := [3]string{x.Source, x.Subject, x.Affected}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		valid = append(valid, x)
	}
	return valid, nil
}

func (db *DB) addSightings(ctx context.Context, s []Sighting, backfill bool) (int, error) {
	valid, err := PrepareSightings(s, string(db.app))
	if err != nil {
		return 0, err
	}
	if len(valid) == 0 {
		return 0, nil
	}
	if backfill {
		for i := range valid {
			valid[i].FirstSeen = backdated(valid[i].PublishedAt)
		}
	} else {
		seeded, err := db.seedTimes(ctx, valid)
		if err != nil {
			return 0, err
		}
		for i := range valid {
			valid[i].FirstSeen = seeded[i]
		}
	}
	if db.pool != nil {
		return db.addSightingsPG(ctx, valid)
	}
	return db.addSightingsSQLite(ctx, valid)
}

// ErrUnscopedLiteLLM marks a sighting-integrity failure. LiteLLM has known bad
// releases, but the package as a whole is not malware; a blank or wildcard
// scope means a producer lost the version information. AddSightings rejects the
// entire batch so the corruption is loud and cannot partly land.
var ErrUnscopedLiteLLM = errors.New("hopper: pkg:pypi/litellm sighting has blank or wildcard scope")

// SightingsFor returns every sighting whose subject is in subjects, grouped by
// subject. Callers pool the sha256 and purl_base of the samples they are
// rendering (one page, or one sample's [sha, purl]) and read the map back. An
// empty subjects slice returns an empty map.
func (db *DB) SightingsFor(ctx context.Context, subjects []string) (map[string][]Sighting, error) {
	if len(subjects) == 0 {
		return map[string][]Sighting{}, nil
	}
	// Ask in the ledger's spelling, answer in the caller's.
	//
	// AddSightings files every row under normalizeSubject, so a caller holding
	// the ordinary spelling of a scoped package (pkg:npm/@scope/pkg) would
	// otherwise be told nothing is known about it while the row sits under
	// pkg:npm/%40scope/pkg. Silence is the most dangerous wrong answer a
	// corroboration ledger can give, and it is indistinguishable from the
	// truthful kind at the call site.
	canonical := make([]string, 0, len(subjects))
	spellings := make(map[string][]string, len(subjects))
	for _, subject := range subjects {
		canon := normalizeSubject(subject)
		if _, dup := spellings[canon]; !dup {
			canonical = append(canonical, canon)
		}
		spellings[canon] = append(spellings[canon], subject)
	}

	var (
		found map[string][]Sighting
		err   error
	)
	if db.pool != nil {
		found, err = db.sightingsForPG(ctx, canonical)
	} else {
		found, err = db.sightingsForSQLite(ctx, canonical)
	}
	if err != nil {
		return nil, err
	}

	out := make(map[string][]Sighting, len(subjects))
	for canon, rows := range found {
		// Under the stored spelling, for callers that already hold it, and
		// under every spelling that asked for it.
		out[canon] = rows
		for _, subject := range spellings[canon] {
			out[subject] = rows
		}
	}
	return out, nil
}

// InsertReport stores an analysis report. Multiple reports per sample are allowed;
// LatestReport returns the most recent.
func (db *DB) InsertReport(ctx context.Context, r *Report) error {
	if db.pool != nil {
		return db.insertReportPG(ctx, r)
	}
	return db.insertReportSQLite(ctx, r)
}

// TryClaimSample acquires an expiring exclusive lease on sha256. The lease is
// stored on the sample row, so every process sharing the database observes the
// same owner. A stale lease may be replaced after ttl; a live lease, including
// one held by the same owner string, is not re-entrant. Callers should therefore
// use a unique owner per unit of work and release it when all feedback is done.
func (db *DB) TryClaimSample(ctx context.Context, sha256, owner string, ttl time.Duration) (bool, error) {
	if sha256 == "" || owner == "" || ttl <= 0 {
		return false, nil
	}
	staleBefore := time.Now().Add(-ttl)
	var ok bool
	var err error
	if db.pool != nil {
		ok, err = db.tryClaimSamplePG(ctx, sha256, owner, staleBefore)
	} else {
		ok, err = db.tryClaimSampleSQLite(ctx, sha256, owner, staleBefore)
	}
	if err == nil && ok {
		db.forgetSHA(sha256)
	}
	return ok, err
}

// ReleaseSampleClaim releases sha256 only when owner still holds its lease.
// It is idempotent: expiry, replacement, or a repeated release is a no-op.
func (db *DB) ReleaseSampleClaim(ctx context.Context, sha256, owner string) error {
	if sha256 == "" || owner == "" {
		return nil
	}
	if db.pool != nil {
		return db.writeSHA(sha256, db.releaseSampleClaimPG(ctx, sha256, owner))
	}
	return db.writeSHA(sha256, db.releaseSampleClaimSQLite(ctx, sha256, owner))
}

// ReportsBySHA256 returns all reports for a sample, newest first.
func (db *DB) ReportsBySHA256(ctx context.Context, sha256 string) ([]*Report, error) {
	if db.pool != nil {
		return db.reportsBySHA256PG(ctx, sha256)
	}
	return db.reportsBySHA256SQLite(ctx, sha256)
}

// LatestReport returns the most recent report of a given type for a sample.
// Returns ErrNotFound if no such report exists.
func (db *DB) LatestReport(ctx context.Context, sha256, reportType string) (*Report, error) {
	if db.pool != nil {
		return db.latestReportPG(ctx, sha256, reportType)
	}
	return db.latestReportSQLite(ctx, sha256, reportType)
}

// ReportIngestStats summarizes one IngestReportsDir run.
type ReportIngestStats struct {
	Scanned              int
	Inserted             int
	SkippedExisting      int
	SkippedMissingSample int
	SkippedInvalid       int
}

// IngestReportsDir walks dir for files named "<sha256>.md" and inserts each
// as a report of the given type and provider. Reports whose content matches
// the latest stored report for that sample are skipped. Reports for samples
// hopper has never seen are counted under SkippedMissingSample and ignored.
//
// This is the single ingest path used by both the `hopper ingest-reports`
// CLI and cyclotron's startup self-heal — keep them in sync by editing here.
func (db *DB) IngestReportsDir(ctx context.Context, dir, reportType, provider string) (ReportIngestStats, error) {
	var stats ReportIngestStats
	if dir == "" {
		return stats, nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		return stats, fmt.Errorf("stat reports dir: %w", err)
	}
	if !info.IsDir() {
		return stats, fmt.Errorf("reports path is not a directory: %s", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return stats, fmt.Errorf("open reports root: %w", err)
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			slog.Warn("close reports root failed", "error", closeErr)
		}
	}()
	walkErr := filepath.WalkDir(dir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if entry.IsDir() {
			if path != dir && strings.HasPrefix(entry.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		stats.Scanned++
		name := entry.Name()
		if filepath.Ext(name) != ".md" {
			stats.SkippedInvalid++
			return nil
		}
		sha := strings.TrimSuffix(name, ".md")
		if !isLowerHexSHA256(sha) {
			stats.SkippedInvalid++
			return nil
		}
		if _, err := db.SampleBySHA256(ctx, sha); err != nil {
			if errors.Is(err, ErrNotFound) {
				stats.SkippedMissingSample++
				return nil
			}
			return err
		}
		relPath, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		file, err := root.Open(relPath)
		if err != nil {
			return err
		}
		content, err := io.ReadAll(file)
		closeErr := file.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if existing, err := db.LatestReport(ctx, sha, reportType); err == nil {
			if existing.Content == string(content) {
				stats.SkippedExisting++
				return nil
			}
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		if err := db.InsertReport(ctx, &Report{
			SHA256:   sha,
			Type:     reportType,
			Content:  string(content),
			Provider: provider,
		}); err != nil {
			return err
		}
		stats.Inserted++
		return nil
	})
	if walkErr != nil {
		return stats, fmt.Errorf("walk reports dir: %w", walkErr)
	}
	return stats, nil
}

// DropSightings deletes every claim the named sources recorded, and clears the
// corroborated flag on any sample left with no evidence at all.
//
// This is the bootstrap half of a reseed: parallax can re-walk most of this
// ledger from the sources' own lists, and a re-walk brings back what the old
// writers never recorded — which releases a claim covers, how strong it is, and
// which body of evidence it belongs to. But a re-walk alone cannot FIX the old
// rows, because a version-less row and a versioned one are different keys: both
// would survive, and the ledger would go on saying every release of a package
// is malware alongside the row that says only 6.0.0 is. So the old rows go
// first and the walk rebuilds them.
//
// Deleting is honest here only because of what these timestamps are. A row's
// first_seen is meant to be when the claim reached us, and for a source whose
// history arrived in one bulk load it is nothing of the kind: this ledger took
// 103,825 rows on 2026-08-19 and 17,959 on 2026-07-10, all stamped with the day
// somebody ran an import. Re-importing recovers real publication dates for the
// sources that publish them and honest epochs for the ones that do not, which
// is strictly better than preserving a load date that never meant anything.
//
// So: use it for sources parallax re-walks completely. NOT for sources whose
// rows arrive one at a time from lookups (virustotal, triage) or from a blog
// sweep (cyclotron:*) — nothing would bring those back, and their timestamps
// are real.
func (db *DB) DropSightings(ctx context.Context, sources []string, dryRun bool) (map[string]int64, error) {
	if len(sources) == 0 {
		return map[string]int64{}, nil
	}
	counts, err := db.sightingCounts(ctx, sources)
	if err != nil {
		return nil, err
	}
	if dryRun || len(counts) == 0 {
		return counts, nil
	}
	if err := db.deleteSightings(ctx, sources); err != nil {
		return nil, err
	}
	// The corroborated flag is deliberately NOT recomputed here.
	//
	// It is denormalized, so a sample whose last citation just went reads as
	// corroborated until something recomputes it — but the honest fix costs
	// two sequential scans of samples, which is 91.7 million rows on the
	// cluster this was written for, and it is work the rebuild immediately
	// undoes: a drop is followed by a re-walk that re-cites most of the same
	// samples. Recompute once, after the rebuild, with
	// [DB.ReconcileCorroborated].
	//
	// The lookup cache is still flushed: it rewrites rows it never enumerated,
	// and without this a server keeps answering from a cached sample whose
	// citation has just been deleted.
	db.flushLookups()
	return counts, nil
}

// SightingSources reports how many claims each source has recorded.
//
// A source absent from the map has never written to this ledger, which is the
// signal a producer needs to tell a first walk from a routine one: a routine
// walk asks only for what is new, while a first walk — or the first after a
// [DB.DropSightings] — must take everything the source has or the history it
// was meant to rebuild is silently filtered away.
func (db *DB) SightingSources(ctx context.Context) (map[string]int64, error) {
	out := map[string]int64{}
	if db.pool != nil {
		rows, err := db.pool.Query(ctx, `SELECT source, count(*) FROM sightings GROUP BY source`)
		if err != nil {
			return nil, fmt.Errorf("hopper: sighting sources: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var source string
			var n int64
			if err := rows.Scan(&source, &n); err != nil {
				return nil, fmt.Errorf("hopper: sighting sources: %w", err)
			}
			out[source] = n
		}
		return out, rows.Err()
	}
	rows, err := db.lite.QueryContext(ctx, `SELECT source, count(*) FROM sightings GROUP BY source`)
	if err != nil {
		return nil, fmt.Errorf("hopper: sighting sources: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only
	for rows.Next() {
		var source string
		var n int64
		if err := rows.Scan(&source, &n); err != nil {
			return nil, fmt.Errorf("hopper: sighting sources: %w", err)
		}
		out[source] = n
	}
	return out, rows.Err()
}

// sightingCounts reports how many rows each named source holds.
func (db *DB) sightingCounts(ctx context.Context, sources []string) (map[string]int64, error) {
	out := map[string]int64{}
	scan := func(source string, n int64) { out[source] = n }

	if db.pool != nil {
		rows, err := db.pool.Query(ctx,
			`SELECT source, count(*) FROM sightings WHERE source = ANY($1) GROUP BY source`, sources)
		if err != nil {
			return nil, fmt.Errorf("hopper: count sightings: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var source string
			var n int64
			if err := rows.Scan(&source, &n); err != nil {
				return nil, fmt.Errorf("hopper: count sightings: %w", err)
			}
			scan(source, n)
		}
		return out, rows.Err()
	}

	for _, source := range sources {
		var n int64
		if err := db.lite.QueryRowContext(ctx,
			`SELECT count(*) FROM sightings WHERE source = ?`, source).Scan(&n); err != nil {
			return nil, fmt.Errorf("hopper: count sightings: %w", err)
		}
		if n > 0 {
			scan(source, n)
		}
	}
	return out, nil
}

func (db *DB) deleteSightings(ctx context.Context, sources []string) error {
	if db.pool != nil {
		if _, err := db.pool.Exec(ctx, `DELETE FROM sightings WHERE source = ANY($1)`, sources); err != nil {
			return fmt.Errorf("hopper: drop sightings: %w", err)
		}
		return nil
	}
	for _, source := range sources {
		if _, err := db.lite.ExecContext(ctx, `DELETE FROM sightings WHERE source = ?`, source); err != nil {
			return fmt.Errorf("hopper: drop sightings: %w", err)
		}
	}
	return nil
}

// corroborationBatch bounds one reconcile statement: how many FLAGGED samples
// a single pass considers, not how wide an id range it covers.
//
// Those are very different on a churned table. samples holds 91.7 million rows
// under a sequence that has reached 3.29 billion, so a fixed id stride spends
// almost all of its round trips on ranges where nothing lives any more —
// measured at 65,820 statements to do the work of a few dozen.
const corroborationBatch = 50_000

// corroborationProgressEvery logs a line after this many flagged samples, so a
// long walk says where it is. A maintenance command that prints nothing for
// twenty minutes is indistinguishable from one that has hung.
const corroborationProgressEvery = 500_000

// ReconcileCorroborated unsets the flag on samples nothing cites any more, or
// cites only at a version they are not.
//
// The second half is what makes this the repair for a real defect rather than
// tidying. Until 2026-09-08 both marking paths were version-blind: any citation
// of a package flagged EVERY sample of it, so one OSV advisory naming 49 exact
// versions of @whalent/agent-core marked 0.3.410 -- which it does not list --
// as cited. Corroborated is not decoration; it drives the sighted claim tier,
// promoter's evidence rules and prism's feeds filter, so those rows were false
// evidence. Running this once after deploying the narrowed marking clears them.
//
// A scope that cannot be narrowed still corroborates the package: ” means the
// source did not say, '*' means every release, and a range names versions SQL
// cannot enumerate. Only a comma list of exact releases is treated as a
// statement about particular artifacts.
//
// The flag is denormalized and nothing else recomputes it, so it is rebuilt
// here: after a drop-and-rebuild, once, when the ledger is settled. Running it
// between a drop and its rebuild only does the work twice, since the re-walk
// re-cites most of what the drop orphaned.
//
// Walks flagged samples in id order, keyset-paginated: each pass takes the next
// batch of corroborated rows through the primary key and asks the sightings
// index whether anything still cites them. Nothing scans the whole table and
// nothing visits an id that no longer exists.
//
// Interrupting it is safe. Each batch commits on its own, so a cancelled run
// leaves the rows it reached correct and the rest as they were; running it
// again finishes the job.
func (db *DB) ReconcileCorroborated(ctx context.Context) (cleared int64, err error) {
	const q = `
		WITH batch AS (
			SELECT id, sha256, purl_base, version FROM samples
			WHERE corroborated AND id > $1
			ORDER BY id LIMIT $2
		), stale AS (
			SELECT b.id FROM batch b
			WHERE NOT EXISTS (SELECT 1 FROM sightings s WHERE s.subject = b.sha256)
			  AND NOT EXISTS (
				SELECT 1 FROM sightings s
				WHERE s.subject = b.purl_base
				  AND (
					s.affected ~ '` + unnarrowableScope + `'
					OR b.version = ANY (string_to_array(replace(s.affected, ' ', ''), ','))
				  )
			  )
		), cleared AS (
			UPDATE samples SET corroborated = false
			WHERE id IN (SELECT id FROM stale)
			RETURNING 1
		)
		SELECT COALESCE((SELECT max(id) FROM batch), 0),
		       (SELECT count(*) FROM batch),
		       (SELECT count(*) FROM cleared)`

	var cursor, seen int64
	nextProgress := int64(corroborationProgressEvery)
	for {
		var last, inBatch, dropped int64
		if db.pool != nil {
			err = db.pool.QueryRow(ctx, q, cursor, corroborationBatch).Scan(&last, &inBatch, &dropped)
		} else {
			last, inBatch, dropped, err = db.reconcileLiteBatch(ctx, cursor)
		}
		if err != nil {
			return cleared, fmt.Errorf("hopper: reconcile corroboration: %w", err)
		}
		if inBatch == 0 {
			break // no flagged samples left beyond the cursor
		}
		cleared += dropped
		seen += inBatch
		cursor = last
		if seen >= nextProgress {
			slog.InfoContext(ctx, "reconciling corroboration",
				"examined", seen, "cleared", cleared, "id", cursor)
			nextProgress = seen + corroborationProgressEvery
		}
	}
	db.flushLookups()
	return cleared, nil
}

// reconcileLiteBatch is one pass of [DB.ReconcileCorroborated] for SQLite,
// which has no data-modifying CTE: the batch is bounded first, then cleared
// within that id window. Two statements where Postgres uses one, and the same
// keyset walk.
func (db *DB) reconcileLiteBatch(ctx context.Context, cursor int64) (last, inBatch, dropped int64, err error) {
	if err := db.lite.QueryRowContext(ctx, `
		SELECT COALESCE(max(id), 0), count(*) FROM (
			SELECT id FROM samples WHERE corroborated AND id > ? ORDER BY id LIMIT ?
		)`, cursor, corroborationBatch).Scan(&last, &inBatch); err != nil {
		return 0, 0, 0, err
	}
	if inBatch == 0 {
		return 0, 0, 0, nil
	}
	//nolint:gosec // G202: liteUnnarrowableScope renders a fixed predicate from a
	// literal column name; the only bound values are the two cursor ints.
	res, err := db.lite.ExecContext(ctx, `
		UPDATE samples SET corroborated = false
		WHERE corroborated AND id > ? AND id <= ?
		  AND NOT EXISTS (SELECT 1 FROM sightings s WHERE s.subject = samples.sha256)
		  AND NOT EXISTS (
			SELECT 1 FROM sightings s
			WHERE s.subject = samples.purl_base
			  AND (
				`+liteUnnarrowableScope("s.affected")+`
				OR ',' || replace(s.affected, ' ', '') || ',' LIKE '%,' || samples.version || ',%'
			  )
		  )`,
		cursor, last)
	if err != nil {
		return 0, 0, 0, err
	}
	dropped, _ = res.RowsAffected() //nolint:errcheck // driver reports it or does not
	return last, inBatch, dropped, nil
}

// BackfillVersion recovers samples.version from the stored location filename for
// package rows that carry an identity but no recorded release (see
// backfillVersionPG). It never overwrites a version already recorded, and it is
// the prerequisite for reconcile-corroborated: a row with no version cannot be
// narrowed against an advisory's affected list, so reconciling first would clear
// real evidence. Postgres-only. dryRun only reports.
func (db *DB) BackfillVersion(ctx context.Context, dryRun bool) (int64, error) {
	if db.pool == nil {
		return 0, nil
	}
	n, err := db.backfillVersionPG(ctx, dryRun)
	if err == nil && !dryRun && n > 0 {
		db.flushLookups()
	}
	return n, err
}

// AcquisitionsRetiredWithoutOutcome counts targets that were claimed for a
// recovery attempt and never reported one, and returns the age of the oldest.
//
// This is the alert that has to ship with the terminal claim, not after it. A
// claimed target is terminal (see tryClaimSightingAcquisitionPG), which is what
// makes "attempt the recovery once, ever" true -- and it is also what makes a
// lost attempt permanent. A pass killed between the claim and the outcome
// leaves a target that will never be tried again and says nothing about it.
//
// In a healthy system this is zero: the row gets finished_at the moment an
// attempt reports success or failure. A non-zero count that persists is work
// the system has silently given up on, and the repair is deliberate --
// ReopenAcquisitions, run by an operator who has decided to spend the fetches.
//
// grace excludes attempts still legitimately in flight; pass something
// comfortably longer than the slowest recovery chain.
func (db *DB) AcquisitionsRetiredWithoutOutcome(ctx context.Context, grace time.Duration) (count int64, oldest time.Duration, err error) {
	// The age is computed in SQL, not by parsing a timestamp back in Go. SQLite
	// stores DATETIME as text and its min() aggregate hands back a different
	// layout than the column itself ("2026-09-08 10:51:03.15+00:00" rather than
	// RFC3339Nano), so a Go-side Parse silently yielded a zero age.
	cutoff := time.Now().UTC().Add(-grace)
	var ageSeconds sql.NullFloat64
	if db.pool != nil {
		err = db.pool.QueryRow(ctx, `
			SELECT count(*),
			       EXTRACT(epoch FROM now() - min(last_attempt))
			  FROM sighting_acquisitions
			 WHERE finished_at IS NULL AND last_attempt IS NOT NULL AND last_attempt < $1`,
			cutoff).Scan(&count, &ageSeconds)
	} else {
		err = db.lite.QueryRowContext(ctx, `
			SELECT count(*),
			       (julianday('now') - julianday(min(last_attempt))) * 86400.0
			  FROM sighting_acquisitions
			 WHERE finished_at IS NULL AND last_attempt IS NOT NULL AND last_attempt < ?`,
			cutoff).Scan(&count, &ageSeconds)
	}
	if err != nil {
		return 0, 0, fmt.Errorf("hopper: count acquisitions retired without outcome: %w", err)
	}
	if ageSeconds.Valid && ageSeconds.Float64 > 0 {
		oldest = time.Duration(ageSeconds.Float64 * float64(time.Second))
	}
	return count, oldest, nil
}

// ReopenAcquisitions deletes acquisition rows so their targets become claimable
// again. It is the ONLY way a terminal target is retried, and it is deliberately
// an operator action: the system never re-opens its own work, because doing so
// on a timer is what re-ran one Wayback query 52 times in a day.
//
// onlyUnfinished restricts the reopen to targets that were claimed and never
// reported an outcome -- the AcquisitionsRetiredWithoutOutcome set, which is
// work that was lost rather than work that failed. Without it, every
// unsuccessful target is reopened, which is the right choice only after
// something that changes the outcome, like a recovery-source fix.
//
// Never reopens an acquired target: those have the bytes.
//
// dryRun counts what the delete would remove, through the same predicate, so
// the preview cannot disagree with the action.
func (db *DB) ReopenAcquisitions(ctx context.Context, targets []string, onlyUnfinished, dryRun bool) (int64, error) {
	// NOT acquired reads the same in both dialects: SQLite has no boolean type,
	// but the column holds 0 or 1 and NOT 0 is 1.
	where := "NOT acquired"
	if onlyUnfinished {
		where += " AND finished_at IS NULL"
	}

	// One verb, chosen once, so the preview and the action can never drift onto
	// different predicates.
	verb := "DELETE FROM"
	if dryRun {
		verb = "SELECT count(*) FROM"
	}

	if db.pool != nil {
		// A nil array means "every target", so naming none reopens all of them.
		var named any
		if len(targets) > 0 {
			named = targets
		}
		stmt := verb + ` sighting_acquisitions WHERE ` + where +
			` AND ($1::text[] IS NULL OR target = ANY($1))`
		if dryRun {
			var n int64
			if err := db.pool.QueryRow(ctx, stmt, named).Scan(&n); err != nil {
				return 0, fmt.Errorf("hopper: count reopenable acquisitions: %w", err)
			}
			return n, nil
		}
		tag, err := db.pool.Exec(ctx, stmt, named)
		if err != nil {
			return 0, fmt.Errorf("hopper: reopen acquisitions: %w", err)
		}
		return tag.RowsAffected(), nil
	}

	// SQLite has no array binding, so a named list becomes placeholders.
	args := make([]any, 0, len(targets))
	if len(targets) > 0 {
		ph := make([]string, len(targets))
		for i, target := range targets {
			ph[i] = "?"
			args = append(args, target)
		}
		where += " AND target IN (" + strings.Join(ph, ", ") + ")"
	}
	// Concatenation, not interpolation: verb and where are literals plus "?"
	// placeholders, and every target is a bound argument.
	stmt := verb + ` sighting_acquisitions WHERE ` + where
	if dryRun {
		var n int64
		if err := db.lite.QueryRowContext(ctx, stmt, args...).Scan(&n); err != nil {
			return 0, fmt.Errorf("hopper: count reopenable acquisitions: %w", err)
		}
		return n, nil
	}
	res, err := db.lite.ExecContext(ctx, stmt, args...)
	if err != nil {
		return 0, fmt.Errorf("hopper: reopen acquisitions: %w", err)
	}
	n, _ := res.RowsAffected() //nolint:errcheck // driver reports it or does not
	return n, nil
}

// MarkClaimHandout records that these samples were handed to a worker, once.
//
// The moment a worker is given work is the only point at which pickup latency
// can be observed, and until 2026-09-08 nothing recorded it: claims live in the
// API server's in-memory tracker, and samples.claimed_at is the live lease,
// cleared when the result lands. So a completed sample kept no evidence of how
// long it waited, and the objective ("a worker starts on a sighting within 15
// seconds") had no measurement at all.
//
// COALESCE, so a redispatch after a lost claim does not overwrite the first
// hand-out with a later one. One statement over the whole batch: this runs on
// every poll from every worker, so it must not be a statement per job.
func (db *DB) MarkClaimHandout(ctx context.Context, shas []string) error {
	if len(shas) == 0 {
		return nil
	}
	if db.pool != nil {
		if _, err := db.pool.Exec(ctx, `
			UPDATE samples SET claimed_first_at = now()
			WHERE sha256 = ANY($1) AND claimed_first_at IS NULL`, shas); err != nil {
			return fmt.Errorf("hopper: mark claim handout: %w", err)
		}
		return nil
	}
	ph := make([]string, len(shas))
	args := make([]any, 0, len(shas)+1)
	args = append(args, time.Now().UTC())
	for i := range shas {
		ph[i] = "?"
		args = append(args, shas[i])
	}
	//nolint:gosec // G202: placeholders only; shas are bound args.
	if _, err := db.lite.ExecContext(ctx,
		`UPDATE samples SET claimed_first_at = ? WHERE claimed_first_at IS NULL AND sha256 IN (`+
			strings.Join(ph, ", ")+`)`, args...); err != nil {
		return fmt.Errorf("hopper: mark claim handout: %w", err)
	}
	return nil
}

// SightedInvestigationLag reports the longest wait for judgement in the
// sighted-pinned queue: available, eligible samples covered by an exact-version
// malicious or suspicious package claim received within SightedPinnedWindow.
// It shares the queue's claim matching and report filter, including completed
// sighted-pinned reviews. Hash and whole-package claims belong to sighted.
//
// The clock starts when the claim, sample and first analysis are all present,
// independently of acquisition attempted_at.
func (db *DB) SightedInvestigationLag(ctx context.Context) (time.Duration, error) {
	now := time.Now().UTC()
	cutoff := now.Add(-SightedPinnedWindow)
	var seconds float64
	var err error
	filter := queueFilter("sighted-pinned", TriageFilter{})
	if db.pool != nil {
		extra, fargs := triageFilterClausePG(filter, 2, "samples")
		args := append([]any{cutoff}, fargs...)
		nowParam := "$" + strconv.Itoa(len(args)+1)
		args = append(args, now)
		err = db.pool.QueryRow(ctx, sightedInvestigationWaitCTE("$1", extra)+`
		 SELECT COALESCE(EXTRACT(epoch FROM `+nowParam+`::timestamptz - min(GREATEST(
		   first_seen, created_at, COALESCE(first_analyzed_at, analyzed_at, created_at)))), 0)
		 FROM eligible`, args...).Scan(&seconds)
	} else {
		extra, fargs := triageFilterClauseSQLite(filter, "samples")
		args := append([]any{cutoff.Format(time.RFC3339Nano)}, fargs...)
		args = append(args, now.Format(time.RFC3339Nano))
		err = db.lite.QueryRowContext(ctx, sightedInvestigationWaitCTE("?", extra)+`
		 SELECT COALESCE((julianday(?) - min(max(
		   julianday(first_seen), julianday(created_at),
		   julianday(COALESCE(first_analyzed_at, analyzed_at, created_at))))) * 86400.0, 0)
		 FROM eligible`, args...).Scan(&seconds)
	}
	if err != nil {
		return 0, fmt.Errorf("hopper: sighted investigation lag: %w", err)
	}
	return time.Duration(max(seconds, 0) * float64(time.Second)), nil
}

// SightedPickupLag reports the longest a sighted sample currently in flight
// waited between entering the queue and being handed to a worker.
//
// Scoped to the sighted tier's own population, which the partial index
// idx_samples_pending_sighted already serves and which stays small because it
// drains (54 rows against a 173k backlog when this was written). That keeps a
// per-scrape measurement off the samples heap.
func (db *DB) SightedPickupLag(ctx context.Context) (time.Duration, error) {
	const pg = `
		SELECT COALESCE(EXTRACT(epoch FROM max(claimed_first_at - created_at)), 0)
		FROM samples
		WHERE corroborated AND cleave_result IS NULL AND skip = '' AND parent = ''
		  AND claimed_first_at IS NOT NULL`
	const lite = `
		SELECT COALESCE(max((julianday(claimed_first_at) - julianday(created_at)) * 86400.0), 0)
		FROM samples
		WHERE corroborated AND cleave_result IS NULL AND skip = '' AND parent = ''
		  AND claimed_first_at IS NOT NULL`
	var seconds float64
	var err error
	if db.pool != nil {
		err = db.pool.QueryRow(ctx, pg).Scan(&seconds)
	} else {
		err = db.lite.QueryRowContext(ctx, lite).Scan(&seconds)
	}
	if err != nil {
		return 0, fmt.Errorf("hopper: sighted pickup lag: %w", err)
	}
	if seconds < 0 {
		seconds = 0
	}
	return time.Duration(seconds * float64(time.Second)), nil
}
