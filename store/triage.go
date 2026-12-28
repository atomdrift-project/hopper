package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// The triage queues: named selections cyclotron's workers pull from, each the
// newest (or most telling) files whose stored label and analysis disagree in
// one particular way. Working a file resolves the disagreement or files a
// report, so a queue drains itself. They are hopper's legacy queues
// (triagequeues.go) on the verdict schema; PLAN.md, "Triage queues on the new
// tables", maps each legacy column and says where a queue was narrowed.
//
// A queue with a time window starts from the flagged scans in it
// (scans_flagged): about 2% of scans, so a window of a day is tens of
// thousands of rows, where all the scans in it are a million.

// TriageDepthCap bounds a depth count: a queue at the cap reports the cap.
const TriageDepthCap = 10_000

// trustedSources are the feeds whose citation of a good file asks for a
// second opinion on its own. hopper.TrustedBadSources is the same list for
// the legacy queues; it goes with them.
var trustedSources = []string{"bazaar", "virussign", "malshare", "vxug", "osm", "osv", "ghsa", "extsentry", "vsxsentry"}

// Tuning carried over from the legacy registry. The windows hold each queue
// near a thousand files in production (PLAN.md has the counts).
const (
	perRouteK        = 10   // highest and lowest: files per file type in one selection
	fpTraitWindow    = 5000 // fp-trait: newest files the worst trait is counted over
	driftCandidates  = 5000 // version-drift: newest candidates given a sibling probe
	pinnedPerPackage = 3    // sighted-pinned: files of one package per round
	sightedOverfetch = 256  // sighted: claims read past the page, for matches that fail later tests
	day              = 24 * time.Hour
	hostileWindow    = 12 * time.Hour
	suspiciousWindow = 12 * time.Hour
	badWindow        = day
	discordWindow    = day
	// badCreated and discordCreated hold those two queues to files created this
	// recently. Their windows above are of the scan, and a rescan renews it, so
	// without a limit on the file's own age each held every old file the fleet
	// rescanned in a day. On 2026-12-13 bad had ~17k files (80% created in the
	// last 3 days) and discord ~18.7k, 14.5k of them also in bad.
	badCreated        = 30 * day
	discordCreated    = 30 * day
	fpTraitWindowTime = day
	popularWindow     = day
	popularTailWindow = 21 * day
	highestWindow     = 7 * day // 3 until 2026-12-23: 4 unreviewed files at 3 days, 204 at 7; 14 reaches past a model release
	lowestWindow      = 30 * day
	createdWindow     = 7 * day // version-drift: files created this recently
	falloutWindow     = 3 * day // fallout: files created this recently

	// falloutDescribeHeadStart is how long after its scan an undescribed
	// fallout file waits before this queue takes it: the describe queue's
	// fallout band asks for the description an hour after the scan and retries
	// every three hours (describe.go), a single LLM call where this queue is a
	// whole agent session. Twelve hours is four tries. A described file that
	// nobody outside has cited is taken at once.
	falloutDescribeHeadStart = "12 hours"
	reviewWindow             = 3 * day // review-purl-72h: package releases created this recently
	nearMissWindow           = 1 * day // near-miss-24h: package releases created this recently
	gauntletWindow           = 3 * day // gauntlet-72h: observations this recent; gauntlet the rest
	confusshionMinBytes      = 32      // confusshion: smaller files hold nothing to review
)

// falloutLevelAlone is prism's bar for a catch no accuser backs: atomscan's
// level must be this strict or stricter (prism's falloutLevelAlone).
const falloutLevelAlone = "3"

// gauntletQueues are the queues Store.gauntlet reads, each true when it holds
// the observations of the last gauntletWindow and false when it holds the
// older ones. Both drain through the one evidence-keyed "gauntlet" report.
var gauntletQueues = map[string]bool{"gauntlet-72h": true, "gauntlet": false}

// Candidate is one file a triage queue hands out: what a worker needs to
// fetch it and to say what was decided about it.
type Candidate struct {
	CreatedAt time.Time
	// ScannedAt is the file's last scan; zero if it was never scanned.
	ScannedAt time.Time
	// Gauntlet is the observation that put the file in the gauntlet queue.
	Gauntlet    *GauntletPick
	Path        string // where it was most recently seen on disk
	Feed        string // the feed of that path
	Label       string
	LabelSource string
	Name        string // the release's PURL without a version
	Version     string
	FileType    string
	SHA256      []byte
	// Top is atomscan's strongest findings.
	Top       []Finding
	SizeBytes int64
	ID        int64
}

// GauntletPick is the newest usable gauntlet observation of a file, as the
// gauntlet queue picked it. Metadata is the run's, as published.
type GauntletPick struct {
	RunID      string
	Expected   string // the label the run expected
	Status     string // what atomscan said in the run
	Scanner    string // the atomscan arm whose miss was picked (see gauntletArms)
	Key        string // evidence key a review answers, once
	ObservedAt string
	Metadata   json.RawMessage
	Payload    json.RawMessage
}

// TriageQueueNames returns every queue name, sorted.
func TriageQueueNames() []string {
	names := make([]string, 0, len(triageQueues)+len(gauntletQueues))
	for name := range gauntletQueues { // Store.gauntlet, which carries its observations
		names = append(names, name)
	}
	for name := range triageQueues {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// TriageFilter narrows a queue before its page is cut, so the head returned
// is the head of the narrowed queue. The zero value narrows nothing.
type TriageFilter struct {
	// Types holds the queue to files of these file types; empty means every type.
	Types []string
	// Popular holds the queue to releases of a package in popular_packages.
	Popular bool
}

// Triage returns up to n files from the named queue, in its order, leaving
// out the files whose digests are in excluded and those filter rules out.
func (st *Store) Triage(ctx context.Context, queue string, n int, excluded [][]byte, filter TriageFilter) ([]Candidate, error) {
	// NULL arrays would exclude everything and match nothing.
	if excluded == nil {
		excluded = [][]byte{}
	}
	if filter.Types == nil {
		filter.Types = []string{}
	}
	if recent, ok := gauntletQueues[queue]; ok {
		return st.gauntlet(ctx, n, recent, excluded, filter)
	}
	selectIDs, ok := triageQueues[queue]
	if !ok {
		return nil, fmt.Errorf("store: triage: no queue %q", queue)
	}
	ids, err := selectIDs(ctx, st, triageSel{queue: queue, excluded: excluded, filter: filter, n: n, k: perRouteK})
	if err != nil {
		return nil, fmt.Errorf("store: triage %s: %w", queue, err)
	}
	return st.candidates(ctx, ids, nil)
}

// TriageDepth reports how many files the named queue would hand out, up to
// TriageDepthCap. A depth is the queue's own selection counted, so it cannot
// drift from what the queue hands out; highest and lowest lift their
// per-type bound so the count is the population rather than one batch.
func (st *Store) TriageDepth(ctx context.Context, queue string) (depth int64, capped bool, err error) {
	var n int
	if recent, ok := gauntletQueues[queue]; ok {
		picks, err := st.gauntlet(ctx, TriageDepthCap, recent, [][]byte{}, TriageFilter{})
		if err != nil {
			return 0, false, err
		}
		n = len(picks)
	} else {
		selectIDs, ok := triageQueues[queue]
		if !ok {
			return 0, false, fmt.Errorf("store: triage depth: no queue %q", queue)
		}
		ids, err := selectIDs(ctx, st, triageSel{queue: queue, excluded: [][]byte{}, n: TriageDepthCap, k: TriageDepthCap})
		if err != nil {
			return 0, false, fmt.Errorf("store: triage depth %s: %w", queue, err)
		}
		n = len(ids)
	}
	return int64(n), n >= TriageDepthCap, nil
}

// triageQueue selects a queue's files: up to sel.n sample ids in its order,
// sel.k files per file type for the queues that bound one.
type triageQueue func(ctx context.Context, st *Store, sel triageSel) ([]int64, error)

// triageSel is what one selection is asked for: the queue's name ($1), the
// digests to leave out ($2), the page size ($3), the filter to narrow it by
// (typesParam and popularParam) and the per-type bound.
type triageSel struct {
	queue    string
	excluded [][]byte
	filter   TriageFilter
	n, k     int
}

// ids runs a queue's selection: extra are its parameters from $4 on.
func (sel triageSel) ids(ctx context.Context, st *Store, query string, extra ...any) ([]int64, error) {
	query, args := bindFilter(query, append([]any{sel.queue, sel.excluded, sel.n}, extra...), sel.filter)
	return st.sampleIDs(ctx, query, args...)
}

// typesParam and popularParam stand in triageFilter for the filter a
// selection is narrowed by. Each queue numbers its own parameters, and
// triageFilter is spliced into them before any query knows how many it has,
// so bindFilter numbers these last, when the query runs.
const (
	typesParam   = "@types"
	popularParam = "@popular"
)

// bindFilter binds the filter's types and popular flag as the parameters
// after args, wherever query names typesParam and popularParam. Every query
// that names one names both, as both come in with triageFilter.
func bindFilter(query string, args []any, filter TriageFilter) (bound string, params []any) {
	types := filter.Types
	if types == nil {
		types = []string{}
	}
	query = strings.ReplaceAll(query, typesParam, "$"+strconv.Itoa(len(args)+1))
	query = strings.ReplaceAll(query, popularParam, "$"+strconv.Itoa(len(args)+2))
	return query, append(args, types, filter.Popular)
}

// num reads a JSON number from a verdict summary, 0 when it is absent or not
// a number, so a malformed summary narrows a queue instead of failing it.
func num(expr string) string {
	return "coalesce(CASE WHEN jsonb_typeof(" + expr + ") = 'number' THEN (" + expr + ")::numeric END, 0)"
}

var (
	floorHostile    = num("f.summary->'hostile'")    // crit 5 findings: legacy max_crit >= 5
	floorSuspicious = num("f.summary->'suspicious'") // crit 4 findings

	// findHostile and findSuspicious count the crit 5 and crit 4 findings a
	// file has, which is what legacy max_crit and suspicious_count recorded.
	// The floor row is NOT that record: scan writes one only when the floor is
	// graver than the model's own class and so overrides it (trait_floor, "None
	// means the floor had nothing to add"), so a file the model already calls
	// hostile has the findings and no floor row. The 3 strongest findings ride
	// on atomscan's verdict ("top"), strongest first, so "any crit 5" and "any
	// crit 4" are exact there and a count saturates at 3. Queues that ask
	// whether the rules found something read these; floorHostile and
	// floorSuspicious ask only whether the floor overrode the model.
	findHostile    = `greatest(` + floorHostile + `, ` + topCount(5) + `)`
	findSuspicious = `greatest(` + floorSuspicious + `, ` + topCount(4) + `)`
)

// topCount counts atomscan's top findings (a) of exactly criticality crit.
func topCount(crit int) string {
	return `(SELECT count(*) FROM jsonb_array_elements(CASE WHEN jsonb_typeof(a.summary->'top') = 'array'
		THEN a.summary->'top' ELSE '[]'::jsonb END) t WHERE ` + num("t->'crit'") + ` = ` + strconv.Itoa(crit) + `)`
}

// unconvictedCap bounds the unconvicted-hostile pair. A queue's depth is its
// selection counted with the page size lifted, so only a cap in the selection
// keeps a depth under a thousand.
const unconvictedCap = 900

// capped holds a queue to its first n files, in the order it ranks them: the
// page and the depth count both stop there, so the queue's population is the
// best n, and the next best come in as those are worked.
func capped(n int, q triageQueue) triageQueue {
	return func(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
		sel.n = min(sel.n, n)
		return q(ctx, st, sel)
	}
}

// popularPackage: s is a release of a package in popular_packages.
const popularPackage = `EXISTS (SELECT 1 FROM names n JOIN popular_packages p ON p.purl_base = n.name WHERE n.id = s.name_id)`

// SQL every sample queue shares, over s (samples), sc (scans) and a
// (atomscan's verdict). $1 is the queue's name, $2 the excluded digests, $3
// the page size; typesParam and popularParam the filter (see bindFilter).
const (
	// triageFilter: the caller's exclusions and filter.
	triageFilter = `s.sha256 <> ALL ($2::bytea[])
		AND (cardinality(` + typesParam + `::text[]) = 0 OR coalesce(s.file_type, '') = ANY (` + typesParam + `::text[]))
		AND (NOT ` + popularParam + `::bool OR ` + popularPackage + `)`
	// triageShared: the labels triage works, triageFilter, and the cooldown a
	// report imposes: a file is parked while its report is newer than its last
	// scan or younger than 72 hours.
	triageShared = `s.label IN ('bad', 'good', 'unknown', 'sighted') AND ` + triageFilter + `
		AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id AND r.report_type = $1
		                AND (r.created_at > sc.scanned_at OR r.created_at > now() - interval '72 hours'))`
	// triageServable: judged, and on disk to be fetched.
	triageServable = `a.outcome = 'ok' AND EXISTS (SELECT 1 FROM locations l WHERE l.sample_id = s.id)`
	// triageSettled: not held by a marker or a good/bad conflict (legacy skip = '').
	triageSettled = `s.label_source IS DISTINCT FROM 'conflict' AND s.label_source IS DISTINCT FROM 'marker'`

	// triageRecent: the flagged scans in the window ($4), with the verdicts
	// the queues read beside them.
	triageRecent = ` FROM scans sc
		JOIN samples s ON s.id = sc.sample_id
		JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
		LEFT JOIN verdicts f ON f.sample_id = s.id AND f.scanner_id = 2
		LEFT JOIN verdicts m ON m.sample_id = s.id AND m.scanner_id = 3
		WHERE sc.flagged AND sc.scanned_at > now() - $4::interval`
	// triageAll: every file, for the queues without a window.
	triageAll = ` FROM samples s
		LEFT JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
		LEFT JOIN scans sc ON sc.sample_id = s.id
		LEFT JOIN verdicts f ON f.sample_id = s.id AND f.scanner_id = 2
		WHERE true`

	newest = ` ORDER BY s.created_at DESC, s.id DESC`
	// purlNamed: the file is a package release, named by a package URL.
	purlNamed = `EXISTS (SELECT 1 FROM names n WHERE n.id = s.name_id AND starts_with(n.name, 'pkg:'))`
	// repair: files no sighting names first; nobody else will catch them.
	repair = ` ORDER BY named(s.sha256, s.name_id, s.version), s.created_at DESC, s.id DESC`
	stale  = ` ORDER BY sc.scanned_at, s.id`
)

// modelCutoff is the false-positive budget a's verdict was graded at, the one
// defaultClassExpr compares fires_at to, with its legacy 25 where none was
// recorded. A level means something only against the model that produced it:
// pending verdicts carry cutoffs of 500, 1500 and 6000, so fires_at is compared
// to this, not across files.
const modelCutoff = `coalesce(CASE WHEN jsonb_typeof(a.summary->'cutoff') = 'number' THEN (a.summary->>'cutoff')::numeric END, 25)`

// createdWithin tests that s was created within d, for a queue that holds its
// files to a recent creation date rather than a recent scan.
func createdWithin(d time.Duration) string {
	return fmt.Sprintf(` AND s.created_at > now() - interval '%d hours'`, int(d.Hours()))
}

// fenced is the FROM of a queue that picks its files in two steps. pick, a
// query of sample ids, chooses the candidates, testing only rows it joins by
// key; the outer query joins what triageRecent does and runs the tests that
// probe other tables (held, parked, popular, archived) once per candidate.
// In one query the planner misjudges those probes (it guesses EXISTS
// (locations) true for 7% of scanned files, where nearly all are held) and
// starts from the table a probe reads: on 2026-12-10 popular-tail walked 14M
// popular releases (14s) and review-30d hashed 22M locations (24s). An
// ARRAY() subquery is planned and run on its own, and `= ANY` of it leaves
// the outer query nothing to start from but the candidates.
func fenced(pick string) string {
	return ` FROM samples s
		JOIN scans sc ON sc.sample_id = s.id
		JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
		LEFT JOIN verdicts f ON f.sample_id = s.id AND f.scanner_id = 2
		LEFT JOIN verdicts m ON m.sample_id = s.id AND m.scanner_id = 3
		WHERE s.id = ANY (ARRAY(` + pick + `))`
}

// windowed is a queue that is its flagged scans in a window, a predicate and
// an order. where tests only the rows triageRecent joins: it picks the
// candidates (see fenced).
func windowed(window time.Duration, where, order string) triageQueue {
	return func(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
		return sel.ids(ctx, st, `SELECT s.id`+fenced(`SELECT s.id`+triageRecent+` AND `+where)+`
			AND `+triageShared+` AND `+triageServable+order+` LIMIT $3`,
			window)
	}
}

// popularOnly holds q to releases of a package in popular_packages, as the
// popular filter does, so the test runs once per candidate in triageShared.
func popularOnly(q triageQueue) triageQueue {
	return func(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
		sel.filter.Popular = true
		return q(ctx, st, sel)
	}
}

// defaultHostileWindow selects default-policy hostile calls even when
// the originating request was benign under its active override. Other queues
// keep their original scan/floor/LLM admission population. where tests the
// rows the pick joins (s, sc, a); probes is the rest of the queue's test,
// run once per candidate (see fenced); order ranks the survivors.
func defaultHostileWindow(window time.Duration, where, probes, order string) triageQueue {
	return defaultClassWindow(window, `= 'hostile'`, where, probes, order)
}

// defaultClassWindow is defaultHostileWindow over the default classes that
// classTest ("= 'hostile'", "IN ('hostile', 'suspicious')") admits.
func defaultClassWindow(window time.Duration, classTest, where, probes, order string) triageQueue {
	return func(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
		return sel.ids(ctx, st, `SELECT s.id`+fenced(`SELECT s.id FROM verdicts a
				JOIN scans sc ON sc.sample_id = a.sample_id
				JOIN samples s ON s.id = a.sample_id
				WHERE a.scanner_id = 1 AND `+defaultClassSQL("a", "")+` `+classTest+`
				  AND `+defaultClassSQL("a", "")+` <> 'benign'
				  AND sc.scanned_at > now() - $4::interval AND `+where)+`
			AND `+triageShared+` AND `+triageServable+` AND `+probes+order+` LIMIT $3`,
			window)
	}
}

// sampleIDs runs a queue's selection.
func (st *Store) sampleIDs(ctx context.Context, query string, args ...any) ([]int64, error) {
	rows, err := st.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

var (
	// strongest: files no sighting names first, as repair has it, then the most
	// severe findings, then the newest.
	strongest = ` ORDER BY named(s.sha256, s.name_id, s.version), ` + findHostile + ` DESC, ` + findSuspicious + ` DESC,
		s.created_at DESC, s.id DESC`
	unconvictedHostile    = `s.label IN ('good', 'unknown') AND ` + triageSettled + ` AND ` + findHostile + ` >= 1`
	unconvictedSuspicious = `s.label IN ('good', 'unknown') AND ` + triageSettled + ` AND ` + findHostile + ` = 0 AND ` +
		findSuspicious + ` >= 2`
	popularOrder = ` ORDER BY (SELECT p.rank FROM names n JOIN popular_packages p ON p.purl_base = n.name WHERE n.id = s.name_id),
		` + findHostile + ` DESC, ` + findSuspicious + ` DESC, s.id DESC`
	// popular: the floor convicts the release, or atomscan's own verdict does.
	// popularOnly adds the package test.
	popular = `s.label_source IS DISTINCT FROM 'conflict' AND (` + findHostile + ` >= 1 OR ` + hostileSQL("a") + `)`
)

// popularPark retires a file whose hostile call has already been answered,
// by these queues or the hostile reviews. It applies to what the floor does
// not convict: a dependency, or a release only atomscan calls hostile, where
// there may be no rule to fix and so nothing else to take it out.
const popularPark = `NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id
		                AND r.report_type IN ('popular', 'popular-tail', 'review-72h', 'review-30d',
		                        'review-purl-72h', 'near-miss-24h', 'fallout', 'highest'))`

// hostileReviewPark retires a file fallout, review-purl-72h, near-miss-24h or highest has
// judged from the first two: each asks whether a hostile call stands, so one
// answer settles it for the others. review-72h and review-30d are the retired
// names; their reports still count. highest asks it of the
// model's call, the one these files mostly owe their place to.
const hostileReviewPark = `NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id
		                AND r.report_type IN ('review-72h', 'review-30d', 'review-purl-72h', 'near-miss-24h', 'fallout', 'highest'))`

// hostileFresh is who fallout and the review queues pick from: settled files
// created in the window ($4), registry entries aside.
var hostileFresh = triageSettled + ` AND coalesce(s.file_type, '') <> 'registry'
		AND s.created_at > now() - $4::interval`

// hostileReviewOpen is what fallout and the review queues ask of each
// candidate: no report has retired it, and it is in no archive.
const hostileReviewOpen = hostileReviewPark + `
		AND NOT EXISTS (SELECT 1 FROM contents c WHERE c.child_ids @> ARRAY[s.id])`

// hostileReview is the review queues' pick: hostileFresh, not labelled bad.
var hostileReview = hostileFresh + ` AND s.label <> 'bad'`

// triageQueues holds every queue but the gauntlet pair: files a published gauntlet run
// saw atomscan misjudge, read by Store.gauntlet, which carries the
// observation with each file.
var triageQueues = map[string]triageQueue{
	// bad: labelled bad, and the floor does not convict: a miss to write
	// traits for.
	"bad": windowed(badWindow, `s.label = 'bad' AND `+triageSettled+` AND `+findHostile+` = 0 AND `+findSuspicious+` <= 1`+
		createdWithin(badCreated), newest),

	// unconvicted: good or unknown files the floor convicts, cut by what a
	// mistake costs. Their -stale twins take the oldest scan first.
	//
	// The hostile pair is capped (capped): since the findings, not the floor
	// row, say what the rules found (findHostile), every unconvicted file the
	// rules and the model agree on is in it, 2.5k a day more than the floor
	// row showed. It keeps the strongest evidence.
	"unconvicted-hostile":          capped(unconvictedCap, windowed(hostileWindow, unconvictedHostile, strongest)),
	"unconvicted-suspicious":       windowed(suspiciousWindow, unconvictedSuspicious, repair),
	"unconvicted-hostile-stale":    capped(unconvictedCap, windowed(hostileWindow, unconvictedHostile, stale)),
	"unconvicted-suspicious-stale": windowed(suspiciousWindow, unconvictedSuspicious, stale),

	"discord": discord,

	// popular: hostile releases of popular packages and the hostile files they
	// depend on; the tail is the releases alone, scanned one to 21 days ago.
	// Ordered by the package's rank, then by the strength of the floor's
	// evidence.
	"popular":      popularHead,
	"popular-tail": popularOnly(popularTail),

	// fallout: atomscan calls it hostile (the class prism's Fallout log reads)
	// and either no LLM explained it or nobody outside cited it. Files created
	// in the last three days, outside any archive; one report retires a file
	// for good. The describe queue's fallout band asks for the explanation
	// first (describe.go); this is the backstop.
	"fallout": defaultHostileWindow(falloutWindow, hostileFresh,
		`CASE WHEN EXISTS (SELECT 1 FROM verdicts lv WHERE lv.sample_id = s.id AND lv.scanner_id = 4
		                      AND coalesce(lv.summary->>'reason', '') <> '')
		         THEN NOT named(s.sha256, s.name_id, s.version)
		         ELSE sc.scanned_at <= now() - interval '`+falloutDescribeHeadStart+`' END
		AND `+hostileReviewOpen, newest),

	// review-purl-72h: the near-term head of prism's /review list -- atomscan
	// calls it hostile and it is not labelled bad -- package releases (a PURL
	// name) created in the last reviewWindow. A package is the one a fix can
	// be published against, and it is still being installed. A report from it,
	// or from fallout, retires a file for good. The rest of the list has no
	// queue of its own: promoter files what needs review under review/.
	"review-purl-72h": defaultHostileWindow(reviewWindow, hostileReview+` AND `+purlNamed, hostileReviewOpen, newest),

	// near-miss-24h: the near-term head of prism's /review page, which lists
	// the traceable catches the Fallout log turns away. Prism decides that
	// from the row (falloutMisses); this approximates it for package releases
	// created in the last nearMissWindow that atomscan calls hostile or
	// suspicious and no review has labelled bad (a bad label passes the grade
	// outright). The file misses a bar when
	//   - its level is none or past falloutLevelAlone (3), the strictest bar
	//     a catch faces: prism also passes a lone accuser to 5 and two to any
	//     level, from a ledger count this selector does not read, so a file
	//     that only accusers carry over the bar is queued here and not on the
	//     page, or
	//   - no LLM read of ours called it hostile with a stated reason.
	// Files review-purl-72h or fallout has already judged are retired by the
	// shared park, so a hostile file the 72h queue took is not asked twice.
	"near-miss-24h": defaultClassWindow(nearMissWindow, `IN ('hostile', 'suspicious')`,
		hostileReview+` AND `+purlNamed+` AND (a.fires_at IS NULL OR a.fires_at < 0 OR a.fires_at > `+falloutLevelAlone+`
			OR NOT EXISTS (SELECT 1 FROM verdicts lv WHERE lv.sample_id = s.id AND lv.scanner_id = 4
			               AND lv.class = 'hostile' AND coalesce(lv.summary->>'reason', '') <> ''))`,
		hostileReviewOpen, newest),

	"fp-trait":      fpTrait,
	"version-drift": versionDrift,
	// highest: good or unknown files the model fires on most tightly, per
	// file type. The archive's own ml row has its members folded in, so a
	// member that fires brings its archive here, as legacy collapsed members
	// onto it.
	// highest and discord honour each other's reports: see discord.
	//
	// highest asks about BENIGN labels: the good files the model is surest of,
	// because those labels set each route's threshold. Measured 2026-12-13, 94%
	// of its reviews were of unlabelled files, which set none, and it ranked
	// raw fires_at across eight rulesets whose median levels differ fourfold. So
	// it takes good files only, at or inside the cutoff their own verdict was
	// graded at (modelCutoff), ranked by how far inside it they sit.
	"highest": outlier(`s.label = 'good' AND m.fires_at <= `+modelCutoff,
		`m.fires_at::numeric / nullif(`+modelCutoff+`, 0)`, highestWindow, false, "discord"),
	// lowest: bad files the model is least sure of, per file type, held to
	// the ones it actually misses (lowestBand). Top-level files only: legacy
	// also took bad members, which rule 8 mostly no longer creates.
	"lowest": outlier(`s.label = 'bad'`,
		`CASE WHEN jsonb_typeof(m.summary->'prob') = 'number' THEN (m.summary->'prob')::numeric END`, lowestWindow, true, ""),
	"acquit":         acquit,
	"second":         second,
	"review":         review,
	"sighted":        sighted,
	"sighted-pinned": sightedPinned,
	// multi-sighted-72h and multi-sighted: files at least two sources name by
	// exact version that atomscan does not call hostile, split at
	// multiSightedHead on the newest of those claims.
	"multi-sighted-72h": multiSighted(true),
	"multi-sighted":     multiSighted(false),
	"confusshion":       confusshion,
	// leverage: collimator's ranking of the good files that most decide the
	// model's default false-positive budget (store/leverage.go).
	"leverage": leverage,
	// oof-fp: collimator's out-of-fold training-partition benign FPs at the
	// default level (store/oof_fp.go).
	"oof-fp": oofFp,
	// appeal: files a customer says atomscan wrongly flagged, with the
	// appeal still open (store/appeal.go).
	"appeal": appeal,
}

// popularHead: releases of popular packages scanned in the last day that are
// hostile themselves, and the hostile files those releases depend on or fetch
// (see [Store.popularDependencies]). A dependency is served in place of the
// release it raises, since that is where the finding is. Ordered by the best
// rank of the popular package concerned, then by the floor's evidence. The
// popular filter applies to what is served, so it leaves the dependencies out.
func popularHead(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	deps, ranks, err := st.popularDependencies(ctx)
	if err != nil {
		return nil, err
	}
	// A dependency's label is read here, not from the cache, so clearing one
	// takes it out at once.
	return sel.ids(ctx, st, `WITH direct AS MATERIALIZED (
			SELECT s.id, s.name_id, `+findHostile+` < 1 AS parkable`+triageRecent+` AND `+popular+`
		), found AS (
			SELECT d.id, p.rank, d.parkable
			FROM direct d
			JOIN names n ON n.id = d.name_id
			JOIN popular_packages p ON p.purl_base = n.name
			UNION ALL
			SELECT t.id, d.rank, true
			FROM unnest($5::bigint[], $6::int[]) AS d (id, rank)
			JOIN samples t ON t.id = d.id AND t.label <> 'good'
		), c AS MATERIALIZED (
			SELECT id, min(rank) AS rank, bool_and(parkable) AS parkable FROM found GROUP BY id
		)
		SELECT s.id FROM c
		JOIN samples s ON s.id = c.id
		JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
		LEFT JOIN scans sc ON sc.sample_id = s.id
		LEFT JOIN verdicts f ON f.sample_id = s.id AND f.scanner_id = 2
		WHERE s.label_source IS DISTINCT FROM 'conflict' AND (NOT c.parkable OR `+popularPark+`)
		  AND `+triageShared+` AND `+triageServable+`
		ORDER BY c.rank, `+findHostile+` DESC, `+findSuspicious+` DESC, s.id DESC
		LIMIT $3`,
		popularWindow, deps, ranks)
}

// popularDependenciesTTL is how long one resolution of the popular packages'
// dependencies is reused. It takes seconds -- every reference of a day's
// popular releases is probed -- and several workers poll the queue.
const popularDependenciesTTL = 10 * time.Minute

// popularDependencyCache is the last resolution. Its lock is held while
// resolving, so that concurrent callers share one.
type popularDependencyCache struct {
	at    time.Time
	ids   []int64
	ranks []int32
	mu    sync.Mutex
}

// popularDependencies returns the hostile files that popular releases scanned
// in the last day depend on or fetch, resolved as [Store.Raise] does, each
// with the best rank of a package that does.
//
// A release can be benign on its own and still inherit, so the references
// start from every scan in the window, not only the flagged ones.
func (st *Store) popularDependencies(ctx context.Context) (ids []int64, ranks []int32, err error) {
	c := &st.popularDeps
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && time.Since(c.at) < popularDependenciesTTL {
		return c.ids, c.ranks, nil
	}
	rows, err := st.pool.Query(ctx, `WITH declared AS MATERIALIZED (
			SELECT r.name_id, r.version, r.kind, r.fetched, min(p.rank) AS rank
			FROM scans sc
			JOIN samples s ON s.id = sc.sample_id
			JOIN names n ON n.id = s.name_id
			JOIN popular_packages p ON p.purl_base = n.name
			JOIN refs r ON r.sample_id = s.id
			WHERE sc.scanned_at > now() - $1::interval
			GROUP BY 1, 2, 3, 4
		)
		SELECT x.id, min(r.rank) FROM declared r
		CROSS JOIN LATERAL (`+hostileTargets("1")+`) x
		GROUP BY x.id`, popularWindow)
	if err != nil {
		return nil, nil, fmt.Errorf("popular dependencies: %w", err)
	}
	var id int64
	var rank int32
	ids, ranks = []int64{}, []int32{}
	if _, err := pgx.ForEachRow(rows, []any{&id, &rank}, func() error {
		ids, ranks = append(ids, id), append(ranks, rank)
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("popular dependencies: %w", err)
	}
	c.ids, c.ranks, c.at = ids, ranks, time.Now()
	return ids, ranks, nil
}

// popularTail is popular's releases past their first day.
func popularTail(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	return sel.ids(ctx, st, `SELECT s.id`+fenced(`SELECT s.id`+triageRecent+` AND `+popular+`
			AND sc.scanned_at <= now() - interval '24 hours'`)+`
		AND `+triageShared+` AND `+triageServable+` AND (`+findHostile+` >= 1 OR `+popularPark+`)`+popularOrder+`
		LIMIT $3`,
		popularTailWindow)
}

// confusshion: files confuSSHion delivered that nobody has reviewed, newest
// first. Reviewed means a report from any queue or a cyclotron ruling; a
// missing-file report only parks the file for 72 hours. No time window: the
// facet bounds the walk, and a file waits until someone judges it.
func confusshion(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	return sel.ids(ctx, st, `SELECT s.id
		FROM facets k
		JOIN sample_facets x ON x.facet_id = k.id
		JOIN samples s ON s.id = x.sample_id
		JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
		LEFT JOIN scans sc ON sc.sample_id = s.id
		WHERE k.name = $4 AND s.size_bytes >= $5 AND `+triageShared+` AND `+triageServable+` AND `+triageSettled+`
		  AND NOT starts_with(coalesce(s.label_source, ''), 'cyclotron:')
		  AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id
		                  AND (r.report_type <> 'missing' OR r.created_at > now() - interval '72 hours'))
		ORDER BY x.sample_id DESC LIMIT $3`,
		sourceFacet+"confusshion", confusshionMinBytes)
}

// fpTrait: every file in the batch fires the same trait, the one on the most
// good files among the newest scanned in the last day, so one bad rule is
// one edit rather than N separate fixes.
func fpTrait(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	return sel.ids(ctx, st, `WITH win AS MATERIALIZED (
			SELECT s.id, s.created_at, a.summary->'top' AS top`+triageRecent+`
			  AND `+triageShared+` AND `+triageServable+` AND s.label = 'good' AND `+triageSettled+`
			  AND `+findHostile+` + `+findSuspicious+` >= 1
			  AND coalesce(CASE WHEN jsonb_typeof(a.summary->'top') = 'array' THEN jsonb_array_length(a.summary->'top') END, 0) > 0
			ORDER BY s.created_at DESC, s.id DESC LIMIT $5
		), worst AS (
			SELECT e->>'id' AS trait FROM win, jsonb_array_elements(win.top) e
			WHERE `+num("e->'crit'")+` >= 4
			GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT 1
		)
		SELECT win.id FROM win, worst
		WHERE win.top @> jsonb_build_array(jsonb_build_object('id', worst.trait))
		ORDER BY win.created_at DESC, win.id DESC LIMIT $3`,
		fpTraitWindowTime, fpTraitWindow)
}

// versionDrift: this release fires, an earlier release of the same package
// did not and is labelled good. Compromise or an over-firing rule; the clean
// sibling gives the judge a diff. Files created in the last week: a scan
// follows creation, so they are among the week's flagged scans.
func versionDrift(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	return sel.ids(ctx, st, `WITH cand AS MATERIALIZED (
			SELECT s.id, s.name_id, s.created_at`+triageRecent+`
			  AND `+triageShared+` AND `+triageServable+` AND s.label IN ('good', 'unknown') AND `+triageSettled+`
			  AND `+findHostile+` + `+findSuspicious+` >= 1 AND s.name_id IS NOT NULL
			  AND s.created_at > now() - $4::interval
			ORDER BY s.created_at DESC, s.id DESC LIMIT $5
		)
		SELECT cand.id FROM cand
		WHERE EXISTS (
			SELECT 1 FROM samples p JOIN verdicts pa ON pa.sample_id = p.id AND pa.scanner_id = 1 AND pa.outcome = 'ok'
			WHERE p.name_id = cand.name_id AND p.id <> cand.id AND p.label = 'good'
			  AND p.label_source IS DISTINCT FROM 'conflict' AND p.label_source IS DISTINCT FROM 'marker'
			  AND NOT EXISTS (SELECT 1 FROM verdicts pf WHERE pf.sample_id = p.id AND pf.scanner_id = 2 AND pf.class <> 'benign')
			  AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(pa.summary->'top') = 'array'
			                  THEN pa.summary->'top' ELSE '[]'::jsonb END) pt WHERE `+num("pt->'crit'")+` >= 4)
			  AND p.created_at <= cand.created_at AND (p.created_at < cand.created_at OR p.id < cand.id))
		ORDER BY cand.created_at DESC, cand.id DESC LIMIT $3`,
		createdWindow, driftCandidates)
}

// discord: the floor and the model disagree about the same bytes, either way
// round -- the floor convicts and the model calls it benign, or the model
// calls it hostile and the floor finds nothing -- in the last day's scans.
// Which detector is wrong is the question: a wrong floor wants a trait
// loosened, a wrong model wants the label it is retrained on, and a right
// model the floor missed wants a trait written.
//
// The model-only side is almost all of it (98% on 2026-11-28, mostly
// unlabelled go modules), so it is ranked like the outliers: round by round
// across file types, every package's strongest disagreement before any
// package's second, the strongest first within a round. A floor conviction
// the model ignores counts its hostile findings, which put it ahead of any
// model-only file, scored by the model's probability.
//
// highest asks the label question of the same model-only files, so the two
// honour each other's reports: a highest ruling settles the label (and a bad
// one hands the file to bad, which writes the trait), and a discord one
// answers highest.
func discord(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	return sel.ids(ctx, st, `WITH c AS MATERIALIZED (
			SELECT s.id, coalesce(s.file_type, '') AS route, coalesce(s.name_id, -s.id) AS pkg, s.created_at,
			       CASE WHEN `+floorHostile+` >= 1 THEN `+floorHostile+` ELSE `+num("m.summary->'prob'")+` END AS strength
			`+triageRecent+`
			  AND `+triageShared+` AND `+triageServable+` AND `+triageSettled+`
			  AND ((`+floorHostile+` >= 1 AND m.class = 'benign')
			    OR (`+findHostile+` = 0 AND `+findSuspicious+` = 0 AND m.class = 'hostile'))
			  AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id AND r.report_type = 'highest')
			  `+createdWithin(discordCreated)+`
		), p AS (
			SELECT id, route, strength, created_at,
			       row_number() OVER (PARTITION BY pkg ORDER BY strength DESC, created_at DESC, id DESC) AS release
			FROM c
		), r AS (
			SELECT id, strength, created_at,
			       row_number() OVER (PARTITION BY route ORDER BY release, strength DESC, created_at DESC, id DESC) AS rank
			FROM p
		)
		SELECT id FROM r ORDER BY rank, strength DESC, created_at DESC, id DESC LIMIT $3`,
		discordWindow)
}

// lowestBand is what keeps lowest finite: of a file type's bad files, only
// those the model scores below both bandCeiling (it leans benign) and the
// type's bandPercentile (the type's own bottom) are asked about, and only in
// a type the model scores at all, which a median at or above scoredMedian
// says. Measured 2026-11-28: types like c, text, ne and json put half their
// bad files near 0 -- the model does not read them, and a label there trains
// nothing -- while pe's bottom 5% still scored 0.89, which is no miss. The
// band took the queue from 86,742 files to 2,238 over 65 types.
//
// The percentiles are taken over every bad file of the type in the window,
// worked or not, so working the bottom does not lower the cut and promote
// the next slice in: the queue drains.
const (
	bandCeiling    = `0.5`
	bandPercentile = `0.05`
	scoredMedian   = `0.05`
)

// outlier is the shape highest and lowest share: per file type, the k files
// whose model reading (score: a numeric SQL expression, NULL for none) is
// most extreme, best first, then round by round across types. Within a type,
// every package's most extreme release comes before any package's second:
// releases of one package are near-copies (go modules average five each), so
// a second label from the same package teaches the model little, and a pass
// that reaches more packages labels more of what it gets wrong. A file with no
// package is its own. A report
// retires a file for good; a "missing" report (the bytes could not be
// served) parks it for 96 hours. Files created in the last 48 hours are left
// for the other queues to settle first.
//
// band holds a queue to the files below lowestBand's cut for their file type;
// a report of type parkedBy, when set, retires a file as the queue's own does.
func outlier(where, score string, window time.Duration, band bool, parkedBy string) triageQueue {
	from := `c`
	if band { // joined: a cut looked up per file was half of lowest's time
		from += ` JOIN t ON t.route = c.route AND t.p50 >= ` + scoredMedian + ` AND c.score <= t.cut`
	}
	return func(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
		return sel.ids(ctx, st, `WITH c AS MATERIALIZED (
			SELECT s.id, coalesce(s.file_type, '') AS route, coalesce(s.name_id, -s.id) AS pkg,
			       `+score+` AS score,
			       (`+triageShared+`
			        AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id
			                        AND (r.report_type IN ($1, $6)
			                          OR (r.report_type = 'missing' AND r.created_at > now() - interval '96 hours')))) AS open
			`+triageRecent+`
			  AND `+triageServable+` AND `+triageSettled+` AND `+where+`
			  AND s.created_at < now() - interval '48 hours'
		), t AS (
			SELECT route, percentile_cont(0.5) WITHIN GROUP (ORDER BY score) AS p50,
			       least(`+bandCeiling+`, percentile_cont(`+bandPercentile+`) WITHIN GROUP (ORDER BY score)) AS cut
			FROM c WHERE score IS NOT NULL AND score >= 0 GROUP BY route
		), p AS (
			SELECT c.id, c.route, c.score, row_number() OVER (PARTITION BY c.pkg ORDER BY c.score, c.id DESC) AS release
			FROM `+from+` WHERE c.score IS NOT NULL AND c.score >= 0 AND c.open
		), r AS (
			SELECT id, score, row_number() OVER (PARTITION BY route ORDER BY release, score, id DESC) AS rank FROM p
		)
		SELECT id FROM r WHERE rank <= $5 ORDER BY rank, score, id DESC LIMIT $3`,
			window, sel.k, parkedBy)
	}
}

// acquit: labelled bad, the floor convicts, but the file was fetched rather
// than reported (no feed in its provenance) and nobody outside names it:
// detection is the only evidence, so it may be wrong. Three days old at
// least; one report retires it.
func acquit(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	return sel.ids(ctx, st, `SELECT s.id`+triageAll+`
		  AND s.label = 'bad' AND jsonb_typeof(s.provenance) = 'object' AND NOT s.provenance ? 'feed'
		  AND `+triageShared+` AND `+triageServable+` AND s.label_source IS DISTINCT FROM 'conflict'
		  AND `+findHostile+` >= 1 AND `+findHostile+` + `+findSuspicious+` >= 2
		  AND s.created_at < now() - interval '72 hours'
		  AND NOT named(s.sha256, s.name_id, s.version)
		  AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id AND r.report_type = 'acquit')`+newest+` LIMIT $3`)
}

// second: good files that a trusted feed, or two independent operators, say
// are malicious, and the floor does not convict: a second opinion. Settled a
// day after their scan; a report holds until a trusted feed cites the file
// again. It starts from the files marked cited (samples_cited_good) and asks
// the ledger itself who cites them, so a mark a withdrawn claim left behind
// costs a row and changes nothing.
func second(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	const cites = `(SELECT g.source, g.operator, g.first_seen FROM sightings g WHERE g.subject = encode(s.sha256, 'hex')
		UNION ALL SELECT g.source, g.operator, g.first_seen FROM names n JOIN sightings g ON g.subject = n.name
		WHERE n.id = s.name_id AND covers(g.affected, s.version))`
	return sel.ids(ctx, st, `SELECT s.id`+triageAll+`
		  AND s.label = 'good' AND s.cited AND `+triageShared+` AND `+triageServable+`
		  AND NOT (`+findHostile+` >= 1 OR `+findHostile+` + `+findSuspicious+` >= 2)
		  AND sc.scanned_at < now() - interval '24 hours'
		  AND (EXISTS (SELECT 1 FROM `+cites+` c WHERE c.source = ANY ($4))
		    OR (SELECT count(DISTINCT c.operator) FROM `+cites+` c) >= 2)
		  AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id AND r.report_type = 'second'
		                  AND r.created_at > coalesce((SELECT max(c.first_seen) FROM `+cites+` c WHERE c.source = ANY ($4)), '-infinity'))`+
		newest+` LIMIT $3`,
		trustedSources)
}

// review: unknown files someone put under review/. Nothing but this queue
// drains the pool, so every class stays in it, ordered by risk: atomscan's
// class (hostile, suspicious, benign), then the floor's hostile and
// suspicious counts, then the model's probability, newest first among equals.
// (cleave's own risk score is not stored.) Promoter files only files a month
// old or more here, so the newest are about a month old.
func review(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	return sel.ids(ctx, st, `SELECT s.id
		FROM (SELECT DISTINCT sample_id FROM locations WHERE path LIKE 'review/%') l
		JOIN samples s ON s.id = l.sample_id
		JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
		LEFT JOIN scans sc ON sc.sample_id = s.id
		LEFT JOIN verdicts f ON f.sample_id = s.id AND f.scanner_id = 2
		LEFT JOIN verdicts m ON m.sample_id = s.id AND m.scanner_id = 3
		WHERE s.label = 'unknown' AND a.outcome = 'ok' AND `+triageSettled+` AND `+triageShared+`
		ORDER BY CASE `+defaultClassSQL("a", "")+` WHEN 'hostile' THEN 0 WHEN 'suspicious' THEN 1 ELSE 2 END,
		         `+findHostile+` DESC, `+findSuspicious+` DESC, `+num("m.summary->'prob'")+` DESC,
		         s.created_at DESC, s.id DESC
		LIMIT $3`)
}

// sightedCandidate is what a file a claim names must be for the sighted
// queues: not bad, judged, on disk, settled, and never reported on by
// sighted (a report there is final for both queues).
var sightedCandidate = `s.label IN ('good', 'unknown', 'sighted') AND ` + triageServable + ` AND ` + triageSettled + `
	AND ` + triageShared + `
	AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id AND r.report_type = 'sighted')`

// sighted: every file a malicious or suspicious claim names, newest claim
// first, to verify the claim (covers() decides which releases a claim
// names). Files sighted-pinned serves are left to it.
//
// Only claims first seen within sightedWindow count, and only on files atomscan
// does not already call hostile: a hostile verdict needs no outside claim to be
// checked, and the review queues take it.
//
// A file only the tria.ge sandbox accuses (sandboxSource) comes after every
// other: a sandbox verdict on whatever someone submitted for detonation is the
// weakest claim the ledger holds, and on 2026-11-28 it was the only claim on
// 23,554 of the 37,883 digest-claimed files here, so newest-first served
// almost nothing else. Any other claim on the same file lifts it.
func sighted(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	const files = ` JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1 LEFT JOIN scans sc ON sc.sample_id = s.id`
	recent := ` AND g.first_seen > now() - interval '` + sightedWindow + `'`
	notHostile := ` AND ` + defaultClassSQL("a", "") + ` <> 'hostile'`
	digest := `SELECT x.id, g.first_seen FROM sightings g
			CROSS JOIN LATERAL (SELECT s.id FROM samples s` + files + `
				WHERE s.sha256 = decode(g.subject, 'hex') AND ` + sightedCandidate + notHostile + `) x
			WHERE g.claim IN ('malicious', 'suspicious') AND NOT starts_with(g.subject, 'pkg:') AND g.subject ~ '^[0-9a-f]{64}$'` + recent
	return sel.ids(ctx, st, `WITH digests AS (
			`+digest+` AND g.source <> $5
			ORDER BY g.first_seen DESC LIMIT $3::int + $4::int
		), sandbox AS (
			`+digest+` AND g.source = $5
			ORDER BY g.first_seen DESC LIMIT $3::int + $4::int
		), packages AS (
			SELECT x.id, g.first_seen FROM sightings g
			CROSS JOIN LATERAL (SELECT s.id FROM names n JOIN samples s ON s.name_id = n.id`+files+`
				WHERE n.name = g.subject AND covers(g.affected, s.version) AND `+sightedCandidate+notHostile+`
				LIMIT $3::int + $4::int) x
			WHERE g.claim IN ('malicious', 'suspicious') AND starts_with(g.subject, 'pkg:')`+recent+`
			ORDER BY g.first_seen DESC LIMIT $3::int + $4::int
		), latest AS (
			SELECT DISTINCT ON (id) id, sandboxed, first_seen FROM (
				SELECT id, false AS sandboxed, first_seen FROM digests
				UNION ALL SELECT id, false, first_seen FROM packages
				UNION ALL SELECT id, true, first_seen FROM sandbox) u
			ORDER BY id, sandboxed, first_seen DESC
		)
		SELECT l.id FROM latest l JOIN samples s ON s.id = l.id
		WHERE NOT EXISTS (SELECT 1 FROM names n JOIN sightings sp ON sp.subject = n.name
		                  WHERE n.id = s.name_id AND sp.claim IN ('malicious', 'suspicious')
		                    AND s.version = ANY (exact_versions(sp.affected)) AND sp.first_seen > now() - interval '24 hours')
		ORDER BY l.sandboxed, l.first_seen DESC, s.created_at DESC, s.id DESC LIMIT $3`,
		sightedOverfetch, sandboxSource)
}

// multiSightedHead is how recent a file's newest corroborating claim must be
// for multi-sighted-72h; multi-sighted holds the older ones.
const multiSightedHead = 72 * time.Hour

// multiSightedWindow bounds the claims multi-sighted counts. Like sighted's
// window it keeps the queue from only growing: a claim older than this
// neither counts toward the two sources nor keeps a file in the queue.
const multiSightedWindow = 30 * day

// multiSighted: releases that at least two distinct sources have called
// malicious or suspicious BY EXACT VERSION (exact_versions()) within
// multiSightedWindow, and that atomscan does not call hostile. Two voices on
// the very bytes is the strongest outside evidence the ledger gives, and
// a miss on it is a detection gap. head selects the files whose newest such
// claim is within multiSightedHead (multi-sighted-72h, near-term); the tail
// keeps the rest.
//
// Both queues drain through their own report type, and a report from either,
// or from sighted, newer than the file's newest claim retires it: that review
// saw this evidence. A later claim reopens it.
func multiSighted(head bool) triageQueue {
	cmp := "<="
	if head {
		cmp = ">"
	}
	return func(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
		return sel.ids(ctx, st, `WITH m AS (
				SELECT s.id, max(g.first_seen) AS newest
				FROM sightings g
				JOIN names n ON n.name = g.subject
				JOIN samples s ON s.name_id = n.id AND s.version = ANY (exact_versions(g.affected))
				WHERE g.claim IN ('malicious', 'suspicious') AND starts_with(g.subject, 'pkg:')
				  AND g.first_seen > now() - $4::interval
				GROUP BY s.id
				HAVING count(DISTINCT g.source) >= 2 AND max(g.first_seen) `+cmp+` now() - $5::interval
			)
			SELECT s.id FROM m
			JOIN samples s ON s.id = m.id
			JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
			LEFT JOIN scans sc ON sc.sample_id = s.id
			WHERE `+triageShared+` AND `+triageServable+` AND `+triageSettled+`
			  AND `+defaultClassSQL("a", "")+` <> 'hostile'
			  AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id
			                  AND r.report_type IN ('multi-sighted-72h', 'multi-sighted', 'sighted')
			                  AND r.created_at > m.newest)
			ORDER BY m.newest DESC, s.id DESC LIMIT $3`,
			fmt.Sprintf("%d hours", int(multiSightedWindow.Hours())), fmt.Sprintf("%d hours", int(multiSightedHead.Hours())))
	}
}

// sightedWindow is how recent a claim must be to put a file in the sighted
// queue, as an SQL interval. The ledger takes thousands of claims a day and the
// fleet reviews a few dozen files, so with no floor the queue only grew: on
// 2026-12-13 it held ~120k files (~42k of them for claims under 30 days old,
// ~10k under 7). A claim older than this ages out whether or not anyone worked it.
const sightedWindow = "7 days"

// sandboxSource is the tria.ge sandbox's name in the sightings ledger.
const sandboxSource = "triage"

// sightedPinnedFiles is sighted-pinned's membership, c: every file the queue
// would hand out, with when its earliest exact-version claim of the last day
// was seen. sightedPinned orders it and sightedPinnedWait measures it, so the
// alert on the queue cannot drift from the queue. $1, $2, typesParam and
// popularParam are triageShared's.
var sightedPinnedFiles = `WITH m AS (
			SELECT s.id, min(g.first_seen) AS sighted FROM sightings g
			JOIN names n ON n.name = g.subject
			JOIN samples s ON s.name_id = n.id AND s.version = ANY (exact_versions(g.affected))
			WHERE g.claim IN ('malicious', 'suspicious') AND starts_with(g.subject, 'pkg:')
			  AND g.first_seen > now() - interval '24 hours'
			GROUP BY s.id
		), c AS (
			SELECT m.id, m.sighted, s.name_id, s.created_at FROM m
			JOIN samples s ON s.id = m.id
			JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
			LEFT JOIN scans sc ON sc.sample_id = s.id
			WHERE ` + sightedCandidate + `
		)`

// sightedPinned: releases a claim of the last day names by exact version
// (exact_versions()),
// a few of each package per round so one package's long list does not crowd
// out the rest.
func sightedPinned(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	return sel.ids(ctx, st, sightedPinnedFiles+`, r AS (
			SELECT id, name_id, row_number() OVER (PARTITION BY name_id ORDER BY sighted, created_at, id) AS rank,
			       min(sighted) OVER (PARTITION BY name_id) AS first
			FROM c
		)
		SELECT id FROM r ORDER BY (rank - 1) / $4, first, name_id, rank LIMIT $3`,
		pinnedPerPackage)
}

// sightedPinnedWait is how long the longest-waiting file sighted-pinned would
// hand out has waited for judgement; zero when it would hand out none.
//
// The clock starts once both the claim and the bytes are here. It cannot
// start at the first scan, as the legacy measure did: the store keeps no
// such time. scans and atomscan's verdict both move with every rescan, and a
// new ruleset rescans everything, so a clock started there would be reset by
// a deploy and hide a stalled queue. Only files atomscan has judged are in
// the queue, so a cited file's first scan is counted; it is the first thing
// the scan queue hands out.
func (st *Store) sightedPinnedWait(ctx context.Context) (time.Duration, error) {
	var seconds *float64
	query, args := bindFilter(sightedPinnedFiles+`
		SELECT extract(epoch FROM now() - min(greatest(sighted, created_at))) FROM c`,
		[]any{"sighted-pinned", [][]byte{}}, TriageFilter{})
	if err := st.pool.QueryRow(ctx, query, args...).Scan(&seconds); err != nil {
		return 0, fmt.Errorf("store: sighted-pinned wait: %w", err)
	}
	if seconds == nil {
		return 0, nil
	}
	return time.Duration(max(*seconds, 0) * float64(time.Second)), nil
}

// sightedPinnedStall is how long sighted-pinned has gone without finishing a
// review while it has files to hand out; zero when it has none.
//
// sightedPinnedWait is the wrong thing to page on. The queue runs saturated
// (about 200 files deep against roughly 18 reviews an hour on 2026-11-30), so
// its oldest file waits many hours with every worker busy and reports flowing.
// A stall is the other failure: nothing completing. The clock starts at the
// later of the last report on any file with a claim of the last day, and the
// oldest eligible file's own start, so a queue that refilled after a drain is
// not charged for the idle time before it. A report from sighted counts, as it
// drains the file from this queue too (see sightedCandidate).
func (st *Store) sightedPinnedStall(ctx context.Context) (time.Duration, error) {
	var seconds *float64
	query, args := bindFilter(sightedPinnedFiles+`, done AS (
			SELECT max(r.created_at) AS at FROM m
			JOIN reports r ON r.sample_id = m.id AND r.report_type IN ('sighted', 'sighted-pinned')
		)
		SELECT extract(epoch FROM now() - greatest(min(greatest(c.sighted, c.created_at)), (SELECT at FROM done))) FROM c`,
		[]any{"sighted-pinned", [][]byte{}}, TriageFilter{})
	if err := st.pool.QueryRow(ctx, query, args...).Scan(&seconds); err != nil {
		return 0, fmt.Errorf("store: sighted-pinned stall: %w", err)
	}
	if seconds == nil {
		return 0, nil
	}
	return time.Duration(max(*seconds, 0) * float64(time.Second)), nil
}

// gauntletArms are the atomscan feed configurations gauntlet publishes, in
// the order a file's miss is attributed when several arms missed it.
var gauntletArms = []string{"ascan", "ascan-supporter", "ascan-zero-day"}

// gauntlet returns the files whose newest usable gauntlet observation says
// atomscan misjudged them under any of its three feed configurations
// (gauntletArms): a good file detected, or a bad one passed. A file is listed
// once, whichever arms missed it. The newest observation is chosen before the
// test, so an old miss does not come back after a newer run shows it fixed.
// recent keeps the files whose observation is inside gauntletWindow, !recent
// the ones outside it; the test is on that newest observation, so a file is in
// exactly one queue. A review answers the file's observation for good, by
// any of its arms' evidence keys; a withdrawn good file is left out.
// The newest observations go first: they judge the rules now deployed, so a
// backfill of old runs cannot bury what the latest runs found.
func (st *Store) gauntlet(ctx context.Context, n int, recent bool, excluded [][]byte, filter TriageFilter) ([]Candidate, error) {
	if filter.Types == nil {
		filter.Types = []string{} // NULL would match nothing
	}
	rows, err := st.pool.Query(ctx, `WITH ranked AS (
			SELECT g.run_id, g.sha256, g.label, r.observed_at, r.metadata,
			       row_number() OVER (PARTITION BY g.sha256 ORDER BY r.observed_at DESC, g.run_id DESC) AS rank
			FROM gauntlet_samples g
			JOIN gauntlet_runs r ON r.id = g.run_id
			WHERE g.eligible AND r.observed_at <> '' AND EXISTS (
				SELECT 1 FROM gauntlet_results v WHERE v.run_id = g.run_id AND v.sha256 = g.sha256
				  AND v.scanner = ANY ($5::text[]) AND v.status IN ('benign', 'detected'))
		), misses AS (
			SELECT c.run_id, c.sha256, c.label, c.observed_at, c.metadata, v.scanner, v.status, v.evidence_key, v.payload,
			       array_agg(v.evidence_key) OVER (PARTITION BY c.sha256) AS keys,
			       row_number() OVER (PARTITION BY c.sha256 ORDER BY array_position($5::text[], v.scanner)) AS pick
			FROM ranked c
			JOIN gauntlet_results v ON v.run_id = c.run_id AND v.sha256 = c.sha256
			WHERE c.rank = 1 AND v.scanner = ANY ($5::text[])
			  AND ((c.label = 'good' AND v.status = 'detected') OR (c.label = 'bad' AND v.status = 'benign'))
		)
		SELECT s.id, c.run_id, c.label, c.status, c.scanner, c.evidence_key, c.payload, c.observed_at, c.metadata
		FROM misses c
		JOIN samples s ON s.sha256 = CASE WHEN c.sha256 ~ '^[0-9a-f]{64}$' THEN decode(c.sha256, 'hex') END
		LEFT JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
		WHERE c.pick = 1 AND (a.outcome IS NULL OR a.outcome = 'ok') AND `+triageSettled+`
		  AND EXISTS (SELECT 1 FROM locations l WHERE l.sample_id = s.id)
		  AND (c.label <> 'good' OR NOT EXISTS (SELECT 1 FROM gauntlet_withdrawals w WHERE w.sha256 = c.sha256))
		  AND s.label NOT IN ('dual-use', 'inconclusive')
		  AND NOT EXISTS (SELECT 1 FROM reports p WHERE p.sample_id = s.id AND p.report_type = 'gauntlet'
		                  AND p.evidence_key = ANY (c.keys))
		  AND s.sha256 <> ALL ($1::bytea[])
		  AND (cardinality($6::text[]) = 0 OR coalesce(s.file_type, '') = ANY ($6::text[]))
		  AND (NOT $7::bool OR `+popularPackage+`)
		  AND (c.observed_at::timestamptz > now() - $3::interval) = $4
		ORDER BY c.observed_at DESC, c.sha256 LIMIT $2`, excluded, n, gauntletWindow, recent, gauntletArms, filter.Types, filter.Popular)
	if err != nil {
		return nil, fmt.Errorf("store: triage gauntlet: %w", err)
	}
	var (
		ids               []int64
		picks             = map[int64]*GauntletPick{}
		id                int64
		p                 GauntletPick
		payload, metadata string
	)
	_, err = pgx.ForEachRow(rows, []any{&id, &p.RunID, &p.Expected, &p.Status, &p.Scanner, &p.Key, &payload, &p.ObservedAt, &metadata}, func() error {
		pick := p
		pick.Payload, pick.Metadata = json.RawMessage(payload), json.RawMessage(metadata)
		ids, picks[id] = append(ids, id), &pick
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: triage gauntlet: %w", err)
	}
	return st.candidates(ctx, ids, picks)
}

// candidates reads what a worker needs for each file, in the order given.
func (st *Store) candidates(ctx context.Context, ids []int64, picks map[int64]*GauntletPick) ([]Candidate, error) {
	out := make([]Candidate, 0, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := st.pool.Query(ctx, `SELECT s.id, s.sha256, s.size_bytes, coalesce(s.file_type, ''), s.label::text,
			coalesce(s.label_source, ''), coalesce(n.name, ''), s.version, s.created_at, sc.scanned_at,
			coalesce(l.path, ''), coalesce(l.feed, ''), a.summary->'top'
		FROM unnest($1::bigint[]) WITH ORDINALITY AS c(id, ord)
		JOIN samples s ON s.id = c.id
		LEFT JOIN names n ON n.id = s.name_id
		LEFT JOIN scans sc ON sc.sample_id = s.id
		LEFT JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = $2
		LEFT JOIN LATERAL (SELECT path, feed FROM locations WHERE sample_id = s.id ORDER BY seen_at DESC, path LIMIT 1) l ON true
		ORDER BY c.ord`, ids, atomscan)
	if err != nil {
		return nil, fmt.Errorf("store: triage candidates: %w", err)
	}
	var (
		c       Candidate
		scanned *time.Time
		top     []byte
	)
	_, err = pgx.ForEachRow(rows, []any{
		&c.ID, &c.SHA256, &c.SizeBytes, &c.FileType, &c.Label, &c.LabelSource, &c.Name,
		&c.Version, &c.CreatedAt, &scanned, &c.Path, &c.Feed, &top,
	}, func() error {
		got := c
		got.CreatedAt = c.CreatedAt.UTC()
		if scanned != nil {
			got.ScannedAt = scanned.UTC()
		}
		if len(top) > 0 && json.Unmarshal(top, &got.Top) != nil {
			got.Top = nil // a malformed summary loses its findings, not the file
		}
		got.Gauntlet = picks[c.ID]
		out = append(out, got)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: triage candidates: %w", err)
	}
	return out, nil
}

// TriageReport is what a triage worker concluded about a file a queue
// handed it, filed under that queue's name (Type).
type TriageReport struct {
	Type        string
	Provider    string
	Content     string
	EvidenceKey string // a gauntlet review: the observation it answers
	SHA256      []byte
}

// ErrGauntletEvidence reports a gauntlet review naming an observation no
// published run holds for the file.
var ErrGauntletEvidence = errors.New("store: no such gauntlet evidence")

// FileReport records r. A gauntlet review answers its observation once:
// repeating it records nothing more. A report on a file hopper does not hold
// is ErrNotFound.
func (st *Store) FileReport(ctx context.Context, r TriageReport) error {
	if r.Type == "gauntlet" {
		var known bool
		if err := st.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM gauntlet_results
			WHERE sha256 = encode($1, 'hex') AND scanner = ANY ($3::text[]) AND evidence_key = $2)`,
			r.SHA256, r.EvidenceKey, gauntletArms).Scan(&known); err != nil {
			return fmt.Errorf("store: report: %w", err)
		}
		if !known {
			return ErrGauntletEvidence
		}
	}
	var held bool
	err := st.pool.QueryRow(ctx, `WITH s AS (SELECT id FROM samples WHERE sha256 = $1), r AS (
			INSERT INTO reports (sample_id, report_type, provider, content, evidence_key)
			SELECT id, $2, $3, $4, $5 FROM s
			ON CONFLICT DO NOTHING)
		SELECT EXISTS (SELECT 1 FROM s)`, r.SHA256, r.Type, r.Provider, r.Content, r.EvidenceKey).Scan(&held)
	switch {
	case err != nil:
		return fmt.Errorf("store: report: %w", err)
	case !held:
		return ErrNotFound
	default:
		return nil
	}
}
