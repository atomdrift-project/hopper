package store

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"time"

	"github.com/atomdrift-project/hopper/scanresult"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/klauspost/compress/zstd"
)

// Stats counts what one [Store.Write] changed.
type Stats struct {
	// Completed are the queued scans the result took off the queue: the
	// files it reached a verdict on that were waiting for a scan, the
	// artifact and any member queued in its own right. A failed scan
	// completes none; its file waits out a back-off and is tried again.
	Completed        []QueuedScan
	Files            int   // files named
	Judged           int   // files whose verdict this result spoke for
	Deferred         int   // members left to their own scan, or to another archive's as recent or more
	NewSamples       int64 // files never seen before
	Retyped          int64 // known files whose type or size the scan set or corrected
	Verdicts         int64 // verdict rows inserted, rewritten because the opinion changed, or refreshed (upsert)
	Stamped          int64 // the artifact's scans row written by a scan that reached a verdict
	JurorsRemoved    int64 // juror and scanner rows dropped because they no longer have an opinion
	Claims           int64 // identity blocks stored or replaced
	ClaimsRemoved    int64 // identity blocks dropped because the file no longer claims anything
	Reports          int64 // reports stored
	ReportsUnchanged int   // reports whose stored copy already matched
	Contents         int64 // containers whose member list was written or removed
	Refs             int64 // references added or changed
	RefsRemoved      int64
	Requeued         int64 // containing archives queued for repair
	Described        int64 // the artifact queued to be described: the LLM gate admitted it, and no LLM said why (QueueDescribe)
	// LLMInputDropped is set when the result described the artifact and so
	// deleted the input stored for its LLM pass (llm_inputs).
	LLMInputDropped bool
	// Late is set when a later scan of the artifact is already recorded: the
	// result is stale, and nothing but unknown files' rows was written.
	Late bool
}

// QueuedScan is a queue row a result completed: when the file was queued
// and at which priority, which says whether this was its first scan or a
// rescan (Priority.IsRescan), and, when the result changed the severity a
// lookup of the file is served (servedClassSQL), from what to what. From and
// To are empty when it did not: a first scan, or a rescan that agreed.
type QueuedScan struct {
	QueuedAt time.Time
	From, To string
	Priority Priority
}

// Changed reports whether the write changed what is known: a row beyond the
// files it only named. A failed scan moving the artifact's last-scan time is
// bookkeeping, not knowledge, and does not count.
func (s *Stats) Changed() bool {
	return s.NewSamples+s.Retyped+s.Verdicts+s.Stamped+s.JurorsRemoved+s.Claims+s.ClaimsRemoved+s.Reports+
		s.Contents+s.Refs+s.RefsRemoved+s.Requeued > 0
}

// Write stores what a scan concluded about files, all of it or none. files[0]
// is the scanned artifact; the rest are what it contains. files must pass
// scanresult.Check, which Write runs first: an error wrapping
// scanresult.ErrMalformed is the result's fault and fails the same way on
// every retry.
//
// The work does not grow with what is already known: a row is written, or
// locked, only where it differs from the stored one, a report only where its
// digest does. What every scan writes is the artifact's one narrow scans
// row. A failed scan never replaces a successful verdict, and a result older
// than the artifact's last recorded scan changes nothing (Stats.Late).
func (st *Store) Write(ctx context.Context, files []scanresult.File) (Stats, error) {
	if err := scanresult.Check(files); err != nil {
		return Stats{}, fmt.Errorf("store: write: %w", err)
	}
	for attempt := 1; ; attempt++ {
		stats, err := st.write(ctx, files)
		if err == nil {
			st.noteRuleset(ctx, files[0].Scan)
		}
		var pgErr *pgconn.PgError
		if err == nil || attempt == writeAttempts || !errors.As(err, &pgErr) ||
			(pgErr.Code != deadlockDetected && pgErr.Code != serializationFailure) {
			return stats, err
		}
		slog.WarnContext(ctx, "store: write: retrying", "artifact", hex.EncodeToString(files[0].SHA256),
			"attempt", attempt, "code", pgErr.Code, "error", pgErr.Message)
		// Writers that deadlocked on the same rows and retried at once would
		// meet again; a random wait, growing with each attempt, parts them.
		wait := time.Duration(rand.Int64N(int64(retryWait << attempt))) //nolint:gosec // jitter, not a secret
		select {
		case <-ctx.Done():
			return stats, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// The SQLSTATEs of a transaction PostgreSQL chose to abort for another's
// sake: it can be tried again as it was.
const (
	deadlockDetected     = "40P01"
	serializationFailure = "40001"
)

// writeAttempts bounds how often Write tries a result that lost a deadlock:
// the writers lock in one order, so a deadlock is rare, and the transaction
// that survives it has gone on by the next try. Before each retry it waits a
// random time up to retryWait doubled per attempt (at most 3.2 s before the
// last, 6.4 s in all): the production migration, 16 to 32 writers on the files popular
// archives share, lost one result to five deadlocks in a row twice in four
// hours when retries followed at once.
const (
	writeAttempts = 8
	retryWait     = 25 * time.Millisecond
)

// write is one attempt at Write.
func (st *Store) write(ctx context.Context, files []scanresult.File) (Stats, error) {
	w := &writer{files: files, enc: st.enc}
	w.stats.Files = len(files)
	start := time.Now()
	conn, err := st.pool.Acquire(ctx)
	recordWritePhase(ctx, "acquire", time.Since(start), err)
	if err != nil {
		return Stats{}, fmt.Errorf("store: write: %w", err)
	}
	start = time.Now()
	// The connection goes back before filing, which takes one of its own: a
	// writer holding one while it waits for another starves the pool.
	err = func() error {
		defer conn.Release()
		return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			w.tx = tx
			if err := w.samples(ctx); err != nil {
				return err
			}
			if late, err := w.late(ctx); err != nil || late {
				w.stats.Late = late
				return err
			}
			if st.afterRead != nil {
				st.afterRead()
			}
			for _, step := range []func(context.Context) error{
				w.verdicts, w.stamp, w.claims, w.contents, w.refs, w.queue, w.describe,
			} {
				if err := step(ctx); err != nil {
					return err
				}
			}
			return nil
		})
	}()
	recordWritePhase(ctx, "transaction", time.Since(start), err)
	if err != nil {
		return Stats{}, fmt.Errorf("store: write: %w", err)
	}
	if !w.stats.Late {
		// The feed lists scanned files, and filters them by their facets.
		st.refile(ctx, w.ids[:1])
		// Contents listed under an archive already labelled take its label.
		// Few are, and asking that of an unlabelled one costs a walk.
		if len(w.files[0].Children) > 0 && w.labelled {
			st.cascade(ctx, w.ids[0])
		}
	}
	st.notify(ctx, "verdict", w.reclassed)
	// A member or dependency a sighting already names is marked cited as it
	// first appears, as an arrival is (see [Store.Ingest]): before, one
	// first seen in a scan stayed unmarked (408 such files on 2026-12-10).
	// The result is stored either way, and Recite repairs a mark missed here.
	if err := st.cite(ctx, w.fresh); err != nil {
		slog.ErrorContext(ctx, "store: write: files a sighting names left unmarked; Recite repairs them",
			"artifact", hex.EncodeToString(files[0].SHA256), "files", len(w.fresh), "error", err)
	}
	return w.stats, nil
}

// writer carries one Write through its statements.
type writer struct {
	// reclaim is set when the scanned artifact's own opinion replaces a newer
	// one that came from an archive's line and would have been held back had
	// the two arrived in order (heldBack): its rows are written as formed at
	// that newer time, so the line, seen again, is settled.
	reclaim    time.Time
	tx         pgx.Tx
	enc        *zstd.Encoder
	rose       map[int64]string // sample id to the class it rose to
	files      []scanresult.File
	ids        []int64         // sample id of files[i]
	fresh      []int64         // ids of the files this write first recorded
	own        []bool          // files[i] holds an opinion only a scan of the file itself gives
	stored     [][]int16       // the jurors files[i] has rows for, as samples read them
	scanned    []bool          // files[i] has been scanned on its own: it has a scans row
	settled    []bool          // member files[i] holds an opinion formed by this scan's time or later
	thinner    []bool          // member files[i]'s line would replace a richer opinion with a looser one
	refresh    []bool          // member files[i] keeps its standalone verdict while refreshing static jurors and report
	storedAtom []storedOpinion // stored atomscan opinion for members with refresh[i] set
	same       []bool          // files[i]'s line is the stored opinion, and would write nothing (sameAs)
	stale      []int           // files whose type or size the scan sets, as first read; lock sets them
	outcome    []conclusion    // what this scan concluded about files[i]
	// reclassed are the files whose served severity (servedClassSQL) this
	// write changed, the artifact's or a member's: a lookup of any of them
	// now answers otherwise.
	reclassed []moved
	stats     Stats
	// labelled is set when the scanned artifact is labelled good or bad.
	labelled bool
	// kept is set when the scanned artifact's stored verdict is one the LLM
	// raised, and this scan would lower it without having asked the LLM
	// (askedLLM): the stored opinion stands.
	kept bool
}

// conclusion is the outcome of a verdict, its class, and its error text when
// it failed.
type conclusion struct {
	outcome string // "" when the file was only named
	class   string // "" when the scan reached none
	err     string
}

// late takes the artifact's lock, which every Write of it holds to commit,
// and reports whether a later scan of it than this one is already recorded.
// Two results for one artifact are stored one after the other, so the older
// can never overwrite the newer, whichever arrives last. The read is its own
// statement so that it sees what a writer that held the lock committed.
func (w *writer) late(ctx context.Context) (bool, error) {
	if _, err := w.tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, w.ids[0]); err != nil {
		return false, fmt.Errorf("artifact lock: %w", err)
	}
	var late bool
	err := w.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM scans WHERE sample_id = $1 AND scanned_at > $2),
		EXISTS (SELECT 1 FROM samples WHERE id = $1 AND label IN ('good', 'bad'))`,
		w.ids[0], w.files[0].Scan.At).Scan(&late, &w.labelled)
	if err != nil {
		return false, fmt.Errorf("artifact lock: %w", err)
	}
	return late, nil
}

// samples makes sure every file has a row, and learns its id and what is
// stored about it. Rows are inserted in digest order so two writers naming the
// same new files cannot deadlock. The files whose type or size the scan sets
// are noted, and set by lock, which takes every sample row the write changes
// in one statement.
func (w *writer) samples(ctx context.Context) error {
	shas, sizes, types := make([][]byte, len(w.files)), make([]int64, len(w.files)), make([]string, len(w.files))
	for i := range w.files {
		shas[i], sizes[i], types[i] = w.files[i].SHA256, w.files[i].Size, w.files[i].Type
	}
	rows, err := w.tx.Query(ctx, `INSERT INTO samples (sha256, size_bytes, file_type)
		SELECT u.sha, nullif(u.size, 0), nullif(u.type, '')
		FROM unnest($1::bytea[], $2::bigint[], $3::text[]) AS u(sha, size, type)
		ORDER BY u.sha
		ON CONFLICT (sha256) DO NOTHING
		RETURNING id`, shas, sizes, types)
	if err != nil {
		return fmt.Errorf("samples: %w", err)
	}
	if w.fresh, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
		return fmt.Errorf("samples: %w", err)
	}
	w.stats.NewSamples = int64(len(w.fresh))

	n := len(w.files)
	w.ids, w.own, w.stored, w.scanned = make([]int64, n), make([]bool, n), make([][]int16, n), make([]bool, n)
	w.settled, w.thinner, w.same = make([]bool, n), make([]bool, n), make([]bool, n)
	w.refresh, w.storedAtom = make([]bool, n), make([]storedOpinion, n)
	all := make([]int, n)
	for i := range all {
		all[i] = i
	}
	w.stale, err = w.read(ctx, all)
	return err
}

// read learns, for the files at idx, their ids and what decides whether a
// line replaces the stored opinion: the jurors stored, whether the file was
// scanned on its own, and atomscan's stored verdict (settled, thinner,
// reclaim). It returns the files among them whose type or size the scan
// sets. Run first over every file, unlocked, and again under lock over the
// files the write will change (lock), so that it decides from what is
// stored when it writes.
func (w *writer) read(ctx context.Context, idx []int) (stale []int, err error) {
	shas, types, sizes := make([][]byte, len(idx)), make([]string, len(idx)), make([]int64, len(idx))
	for j, i := range idx {
		shas[j], types[j], sizes[j] = w.files[i].SHA256, w.files[i].Type, w.files[i].Size
	}
	juror := make([]int16, 0, len(jurors))
	for _, id := range jurors {
		juror = append(juror, id)
	}
	rows, err := w.tx.Query(ctx, `SELECT u.ord, s.id,
			ARRAY(SELECT v.scanner_id FROM verdicts v WHERE v.sample_id = s.id AND v.scanner_id = ANY($2)),
			EXISTS (SELECT 1 FROM scans c WHERE c.sample_id = s.id),
			coalesce(a.formed_at >= $6, false),
			(u.type <> '' AND s.file_type IS DISTINCT FROM u.type) OR (s.size_bytes IS NULL AND u.size > 0),
			a.class::text, a.fires_at, coalesce(a.summary->>'reason', '') <> '', coalesce(a.summary ? 'top', false),
			a.formed_at, a.outcome::text, a.ruleset, a.digest, a.summary, coalesce(a.summary->>'by', '')
		FROM unnest($1::bytea[], $3::text[], $4::bigint[]) WITH ORDINALITY AS u(sha, type, size, ord)
		JOIN samples s ON s.sha256 = u.sha
		LEFT JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = $5`,
		shas, juror, types, sizes, atomscan, w.files[0].Scan.At)
	if err != nil {
		return nil, fmt.Errorf("sample ids: %w", err)
	}
	var (
		ord, id                  int64
		held                     []int16
		scanned, settled, retype bool
		stored                   storedOpinion
	)
	if _, err := pgx.ForEachRow(rows, []any{
		&ord, &id, &held, &scanned, &settled, &retype,
		&stored.class, &stored.firesAt, &stored.reason, &stored.top, &stored.formedAt,
		&stored.outcome, &stored.ruleset, &stored.digest, &stored.summary, &stored.by,
	}, func() error {
		i := idx[ord-1]
		own := slices.ContainsFunc(held, func(s int16) bool {
			return s == jurors["llm"] || s == jurors["drift_heuristic"] || s == jurors["drift_llm"] || s == jurors["drift_ml"]
		})
		w.ids[i], w.own[i], w.stored[i] = id, own, held
		w.scanned[i], w.settled[i], w.thinner[i] = scanned, settled && i > 0, false
		w.refresh[i], w.storedAtom[i] = false, storedOpinion{}
		w.same[i] = len(held) == 0 && w.sameAs(i, &stored)
		if i == 0 {
			w.reclaim, w.kept = time.Time{}, false
		}
		old, hasOld := stored.facts()
		line, hasLine := factsOf(w.files[i].Verdict)
		switch {
		case !hasOld || !hasLine:
		case i > 0:
			w.thinner[i] = heldBack(old, line)
			if !w.settled[i] && (w.own[i] || w.thinner[i]) && w.canStaticRefresh(i, &stored) {
				w.refresh[i] = true
				w.storedAtom[i] = storedOpinion{
					class:    stored.class,
					formedAt: stored.formedAt,
					firesAt:  stored.firesAt,
					outcome:  stored.outcome,
					ruleset:  stored.ruleset,
					by:       stored.by,
					digest:   bytes.Clone(stored.digest),
					summary:  bytes.Clone(stored.summary),
					reason:   stored.reason,
					top:      stored.top,
				}
			}
		case stored.by == "llm" && classRank[line.class] < classRank[old.class] && !w.askedLLM():
			w.kept = true
		case stored.formedAt.After(w.files[0].Scan.At) && heldBack(line, old):
			w.reclaim = *stored.formedAt
		default:
		}
		if retype {
			stale = append(stale, i)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("sample ids: %w", err)
	}
	return stale, nil
}

// askedLLM reports whether the scan put the artifact to the LLM: its line
// carries the opinion of a call that worked, or says scan's gate ran and found
// nothing to ask. A worker with no LLM runs no gate, and one whose call is
// still out, or failed, has admitted the artifact without an answer. None of
// those can say the LLM was wrong. On 2026-12-22 triage rescans with no LLM
// twice lowered pymilvus 3.0.6, a live credential stealer the LLM had called
// hostile, to benign. A worker that has the LLM posts again with its answer,
// whatever it is, so a kept verdict lasts only until the LLM is next asked.
func (w *writer) askedLLM() bool {
	var opinion struct {
		Outcome string `json:"outcome"`
	}
	if o, has := w.files[0].Jurors["llm"]; has && json.Unmarshal(o, &opinion) == nil && cmp.Or(opinion.Outcome, "ok") == "ok" {
		return true
	}
	var verdict struct {
		LLMAdmission string `json:"llm_admission"`
	}
	return json.Unmarshal(w.files[0].Verdict, &verdict) == nil && verdict.LLMAdmission == "none"
}

// formed is the time file i's opinion rows are written as formed: the scan's,
// or, for the scanned artifact reclaiming its opinion (writer.reclaim), the
// time of the opinion it replaces.
func (w *writer) formed(i int) time.Time {
	if i == 0 && !w.reclaim.IsZero() {
		return w.reclaim
	}
	return w.files[i].Scan.At
}

// storedOpinion is a file's stored atomscan verdict, as read beside its row.
type storedOpinion struct {
	class    *string // nil when there is no stored verdict, or it reached no class
	formedAt *time.Time
	firesAt  *int
	outcome  *string
	ruleset  *string
	by       string // the juror that decided it
	digest   []byte
	summary  []byte // without the engine, which no comparison reads
	reason   bool   // it carries a reason: the interpretation a person reads
	top      bool   // it carries findings
}

// sameAs reports whether file i's atomscan line is certainly the stored
// opinion, so that storing it writes nothing (upsertChanged): the same
// outcome, class, level, report and summary, under the same ruleset, the
// stored one formed no more than refreshAge before this scan. Any doubt
// answers false; the write then locks the file and decides under the lock.
// A line with a juror to store is never the same, nor a file with juror
// rows (read): whether they change is the insert's to say.
func (w *writer) sameAs(i int, s *storedOpinion) bool {
	f := &w.files[i]
	for name := range f.Jurors {
		if w.speaks(i, name) {
			return false
		}
	}
	if f.Verdict == nil || len(f.Scanners) > 0 || s.formedAt == nil || s.outcome == nil ||
		s.ruleset == nil || *s.ruleset != f.Scan.Ruleset || !bytes.Equal(s.digest, f.Report) ||
		s.formedAt.Before(f.Scan.At.Add(-refreshWindow)) {
		return false
	}
	var head struct {
		FiresAt *int   `json:"fires_at"`
		Outcome string `json:"outcome"`
		Class   string `json:"class"`
	}
	var line map[string]any
	if json.Unmarshal(f.Verdict, &head) != nil || json.Unmarshal(f.Verdict, &line) != nil {
		return false
	}
	switch {
	case cmp.Or(head.Outcome, "ok") != *s.outcome,
		s.class == nil && head.Class != "" || s.class != nil && *s.class != head.Class,
		(head.FiresAt == nil) != (s.firesAt == nil) || head.FiresAt != nil && *head.FiresAt != *s.firesAt:
		return false
	default:
	}
	delete(line, "outcome")
	delete(line, "class")
	delete(line, "fires_at")
	if f.Scan.Level != 0 && f.Scan.Level != impliedLevel {
		line["level"] = float64(f.Scan.Level)
	}
	if cutoff := f.Scan.PolicyCutoff(); cutoff != nil {
		line["cutoff"] = float64(*cutoff)
	}
	if formula, shape := moleculeOf(f.ReportLine); shape != "" {
		line["mol"], line["shape"] = formula, shape
	}
	var stored map[string]any
	if s.summary != nil && json.Unmarshal(s.summary, &stored) != nil {
		return false
	}
	delete(stored, "eng")
	if len(line) == 0 && len(stored) == 0 {
		return true
	}
	return reflect.DeepEqual(line, stored)
}

func (o *storedOpinion) facts() (opinionFacts, bool) {
	if o.class == nil || o.formedAt == nil {
		return opinionFacts{}, false
	}
	return opinionFacts{class: *o.class, firesAt: o.firesAt, reason: o.reason, top: o.top}, true
}

// opinionFacts is what deciding between two opinions of a file reads.
type opinionFacts struct {
	firesAt     *int
	class       string
	reason, top bool
}

// factsOf reads a verdict object; false for none, or for a failed scan,
// which has its own rule in verdicts.
func factsOf(verdict json.RawMessage) (opinionFacts, bool) {
	if verdict == nil {
		return opinionFacts{}, false
	}
	var v struct {
		Outcome string            `json:"outcome"`
		Class   string            `json:"class"`
		FiresAt *int              `json:"fires_at"`
		Reason  string            `json:"reason"`
		Top     []json.RawMessage `json:"top"`
	}
	if json.Unmarshal(verdict, &v) != nil || cmp.Or(v.Outcome, "ok") != "ok" || v.Class == "" {
		return opinionFacts{}, false
	}
	return opinionFacts{firesAt: v.FiresAt, class: v.Class, reason: v.Reason != "", top: len(v.Top) > 0}, true
}

// classRank orders classes by severity.
var classRank = map[string]int{"benign": 1, "suspicious": 2, "hostile": 3}

// heldBack reports whether the newer opinion of a file should not replace
// the older: it says less (no reason where the older has one, or no
// findings where it has them) and is no tighter (neither a more severe class
// nor, at the same class, a tighter level).
//
// A member's line comes from scanning the archive that holds the file, which
// often reads less of it than a scan of the file itself: a shallower walk, no
// interpretation, a coarser level. Seen in the migration rehearsal: a stealer
// judged hostile at L12 with an LLM reason and three crit-5 findings was
// replaced, minutes later, by an archive's line for it at L25 with neither
// (TestWriteMemberLineKeepsRicherVerdict). A line as rich as the stored
// verdict replaces it at any level, as a newer opinion should, and a tighter
// one replaces it however thin, so newer rules still convict.
//
// An older verdict with no level and no reason is not held: it predates the
// levels the newer one is compared by, and kept, no scan of its archive could
// ever correct it.
//
// The writer asks it both ways, so arrival order does not decide: a member's
// line that is held back against the stored opinion is not written
// (writer.thinner), and the scanned artifact's own opinion replaces a newer
// one from an archive's line that would have been held back against it
// (writer.reclaim).
func heldBack(older, newer opinionFacts) bool {
	if older.firesAt == nil && !older.reason {
		return false
	}
	if (!older.reason || newer.reason) && (!older.top || newer.top) {
		return false // says as much
	}
	if n, o := classRank[newer.class], classRank[older.class]; n != o {
		return n < o
	}
	fires := func(l *int) bool { return l != nil && *l >= 0 }
	tighter := fires(newer.firesAt) && (!fires(older.firesAt) || *newer.firesAt < *older.firesAt)
	return !tighter
}

// stamp records that the artifact was scanned: when, and, for a scan that
// reached a verdict, under which ruleset and engine. A failed scan moves only
// the time, so the verdict from the last scan that worked keeps the ruleset
// it was confirmed under (on a first row too: a member scanned alone for the
// first time takes its verdict's) and the file stops looking overdue to the
// rescan-by-age sweep. So does a scan whose verdict was not taken
// (writer.kept). An earlier upload than the one recorded, or the same
// one again, writes nothing.
//
// It also records whether the scan left something for triage (scans.flagged):
// atomscan, the floor or the model not benign, or a bad label. Runs after the
// verdicts step, so it reads what this scan concluded.
//
// And what scan's LLM gate decided of the artifact (scans.llm_admission), as
// its verdict object says: kept, like the ruleset, from the last scan that
// reached a verdict, and NULL when that scan does not say. A word hopper does
// not know is logged and stored as not saying, so a newer worker's file falls
// back to the older rule rather than failing its upload.
func (w *writer) stamp(ctx context.Context) error {
	scan, outcome := w.files[0].Scan, w.outcome[0].outcome
	if outcome == "" {
		return nil // the artifact's line carries no verdict: nothing was concluded
	}
	formed := outcome == "ok" && !w.kept // the stored verdict is this scan's
	var (
		admission *string
		v         struct {
			LLMAdmission string `json:"llm_admission"`
		}
	)
	if formed && json.Unmarshal(w.files[0].Verdict, &v) == nil {
		switch v.LLMAdmission {
		case "":
		case "required", "optional", "none":
			admission = &v.LLMAdmission
		default:
			slog.WarnContext(ctx, "store: write: unknown llm_admission, stored as not known",
				"artifact", hex.EncodeToString(w.files[0].SHA256), "llm_admission", v.LLMAdmission)
		}
	}
	tag, err := w.tx.Exec(ctx, `INSERT INTO scans (sample_id, scanned_at, ruleset, engine, flagged, llm_admission, confirmed_at)
		SELECT $1, $2, coalesce(v.ruleset, $3), coalesce(v.summary->>'eng', $4),
		       EXISTS (SELECT 1 FROM verdicts f WHERE f.sample_id = $1 AND f.scanner_id = ANY($7) AND f.class <> 'benign')
		       OR EXISTS (SELECT 1 FROM samples s WHERE s.id = $1 AND s.label = 'bad'),
		       $8::text, CASE WHEN $5 THEN $2::timestamptz END
		FROM (VALUES (1)) AS one
		LEFT JOIN verdicts v ON NOT $5 AND v.sample_id = $1 AND v.scanner_id = $6 AND v.outcome = 'ok'
		ON CONFLICT (sample_id) DO UPDATE SET scanned_at = EXCLUDED.scanned_at, flagged = EXCLUDED.flagged,
			ruleset = CASE WHEN $5 THEN EXCLUDED.ruleset ELSE scans.ruleset END,
			engine  = CASE WHEN $5 THEN EXCLUDED.engine ELSE scans.engine END,
			llm_admission = CASE WHEN $5 THEN EXCLUDED.llm_admission ELSE scans.llm_admission END,
			confirmed_at = coalesce(EXCLUDED.confirmed_at, scans.confirmed_at)
		WHERE scans.scanned_at < EXCLUDED.scanned_at
		   OR (scans.scanned_at = EXCLUDED.scanned_at AND $5
		       AND (scans.ruleset, scans.engine) IS DISTINCT FROM (EXCLUDED.ruleset, EXCLUDED.engine))`,
		w.ids[0], scan.At, scan.Ruleset, scan.Engine, formed, atomscan,
		[]int16{atomscan, jurors["floor"], jurors["ml"]}, admission)
	if err != nil {
		return fmt.Errorf("stamp: %w", err)
	}
	if formed {
		w.stats.Stamped = tag.RowsAffected()
	}
	return nil
}

// verdicts writes the verdict rows that differ from the stored ones, with
// their reports, and drops the rows of jurors that no longer have an opinion.
//
// A row is written when the opinion in it differs (outcome, class, level,
// report or summary), and refreshed when a newer scan agrees with it under
// another ruleset or after refreshAge (upsert). Any other rescan that finds
// the same thing writes no verdict; that it happened is the artifact's scans
// row (see stamp). So the ruleset and formed_at on a verdict say when its
// opinion was formed or last confirmed, and no scan replaces an opinion
// formed after it (another archive's newer reading of a shared member, say).
//
// A scan that failed never replaces atomscan's row from one that succeeded:
// an error on a rescan does not erase what is known. The same holds for
// another scanner's row: its failure does not replace what it found when it
// last worked.
//
// Another scanner's row carries that scanner's own stamp, and is written by
// the same rule as a juror's: a new signature database that finds the same
// thing refreshes it, the same database within refreshAge writes nothing.
// Unlike a juror's, it is never removed
// for being absent: whether a scanner runs depends on the uploading host, not
// on the file, so only the scanner's own report replaces its row.
func (w *writer) verdicts(ctx context.Context) error {
	w.rose = map[int64]string{}
	r, err := w.rows(nil)
	if err != nil {
		return err
	}
	// Decide again under lock: whether a line is held back, settled or
	// reclaims depends on rows another writer may be changing, and the
	// insert's own conflict test covers only formed_at. A file whose line
	// is the stored opinion is not locked (sameAs), so a file every archive
	// reads alike stays free (TestWriteRaceKeepsRicherVerdict).
	changing := w.changing(r)
	if err := w.lock(ctx, maps.Clone(changing)); err != nil {
		return err
	}
	if r, err = w.rows(changing); err != nil {
		return err
	}
	w.stats.Judged, w.stats.Deferred, w.stats.ReportsUnchanged = r.judged, r.deferred, r.reports
	if w.kept {
		slog.InfoContext(ctx, "store: write: kept the LLM's verdict; this scan lowers it without asking the LLM",
			"artifact", hex.EncodeToString(w.files[0].SHA256), "scanned_class", w.outcome[0].class,
			"ruleset", w.files[0].Scan.Ruleset, "scanned_at", w.files[0].Scan.At)
	}
	if len(r.lead.ids) == 0 {
		return nil
	}
	reformed, err := w.reformed(ctx, r)
	if err != nil {
		return err
	}
	// atomscan's and the other scanners' rows first, then the jurors': every
	// writer takes them in that order, each part in key order, so two cannot
	// deadlock.
	var discoveryStart, discoveryClear []int64
	n, err := w.upsert(ctx, &r.lead, reformed, func(id int64, old []byte, rose bool, class *string, from *string, to string) {
		if to != "hostile" && from != nil && *from == "hostile" {
			discoveryClear = append(discoveryClear, id)
		} else if to == "hostile" && from == nil && r.file[id] == 0 && w.reclaim.IsZero() && w.outcome[0].outcome == "ok" {
			discoveryStart = append(discoveryStart, id)
		}
		if report := w.files[r.file[id]].Report; report != nil && !bytes.Equal(old, report) {
			w.stats.Reports++
			w.stats.ReportsUnchanged--
		}
		// Worse than a verdict it already had: the archives holding it were
		// judged on a reading of it that is now too kind.
		if rose {
			w.rose[id] = *class
		}
		// A lookup of the file is now served another severity. Nothing
		// was cached about a file that had no verdict (from is nil).
		if from != nil && *from != to {
			w.reclassed = append(w.reclassed, moved{from: *from, to: to, id: id})
		}
	})
	if err != nil {
		return fmt.Errorf("verdicts: %w", err)
	}
	w.stats.Verdicts = n
	if len(discoveryClear) > 0 || len(discoveryStart) > 0 {
		if _, err := w.tx.Exec(ctx, `UPDATE samples s SET first_hostile_at =
			CASE WHEN s.id = ANY($2) THEN statement_timestamp() END
			WHERE (s.first_hostile_at IS NOT NULL AND s.id = ANY($1))
			OR (s.id = ANY($2) AND s.acquired_independently AND s.first_hostile_at IS NULL
				AND s.label = 'unknown' AND EXISTS (
					SELECT 1 FROM verdicts v WHERE v.sample_id = s.id AND v.scanner_id = 1
					AND v.summary->>'by' IN ('floor', 'ml', 'drift_heuristic', 'llm', 'drift_llm')))`,
			discoveryClear, discoveryStart); err != nil {
			return fmt.Errorf("record discovery: %w", err)
		}
	}
	if n, err = w.upsert(ctx, &r.held, nil, nil); err != nil {
		return fmt.Errorf("jurors: %w", err)
	}
	w.stats.Verdicts += n
	if len(r.gone.ids) == 0 {
		return nil
	}
	tag, err := w.tx.Exec(ctx, `DELETE FROM verdicts d USING (
			SELECT v.sample_id, v.scanner_id FROM verdicts v
			JOIN unnest($1::bigint[], $2::smallint[], $3::timestamptz[]) AS g(sample_id, scanner_id, at)
			  ON v.sample_id = g.sample_id AND v.scanner_id = g.scanner_id
			WHERE v.formed_at <= g.at
			  AND NOT EXISTS (SELECT 1 FROM verdicts a WHERE a.sample_id = v.sample_id AND a.scanner_id = $4 AND a.formed_at > g.at)
			ORDER BY 1, 2 FOR UPDATE OF v) k
		WHERE d.sample_id = k.sample_id AND d.scanner_id = k.scanner_id`, r.gone.ids, r.gone.scanners, r.gone.times, atomscan)
	if err != nil {
		return fmt.Errorf("stale jurors: %w", err)
	}
	w.stats.JurorsRemoved = tag.RowsAffected()
	return nil
}

// verdictRows is what one pass over the files would store.
type verdictRows struct {
	file       map[int64]int // sample id to index in files
	lead, held opinionRows   // atomscan's and other scanners' rows; jurors' rows
	gone       struct {      // juror rows to drop, and the time each scan formed
		ids      []int64
		scanners []int16
		times    []time.Time
	}
	judged, deferred, reports int
}

// rows builds the verdict rows the files' lines would store, from what read
// decided, and records what the scan concluded about each file. With only
// set, the rows of other files are left out: they would change nothing.
func (w *writer) rows(only map[int64]bool) (*verdictRows, error) {
	r := &verdictRows{file: make(map[int64]int, len(w.files))}
	w.outcome = make([]conclusion, len(w.files))
	for i := range w.files {
		f := &w.files[i]
		if f.Report != nil {
			// Until the write stores it: every report it does not is one
			// already stored, or one of a member it leaves alone.
			r.reports++
		}
		if f.Verdict == nil {
			continue
		}
		if i > 0 && (w.own[i] || w.settled[i] || w.thinner[i]) && !w.refresh[i] {
			// The LLM or isomer has judged this file in a scan of its own,
			// which read everything a member's line can say and more; or
			// another archive's scan, as recent as this one or more, formed
			// its opinion; or the stored opinion says more than this line
			// (heldBack). The file keeps it: replacing it here would only be
			// undone, and two archives scanned in the same second would undo
			// each other on every pass.
			r.deferred++
			continue
		}
		if i == 0 && w.kept || i > 0 && w.refresh[i] {
			r.deferred++
		} else {
			r.judged++
		}
		var verdict struct {
			Outcome string `json:"outcome"`
			Class   string `json:"class"`
			Error   string `json:"error"`
		}
		if err := json.Unmarshal(f.Verdict, &verdict); err != nil {
			return nil, fmt.Errorf("file %d: verdict: %w", i, err)
		}
		w.outcome[i] = conclusion{cmp.Or(verdict.Outcome, "ok"), verdict.Class, verdict.Error}
		if only != nil && !only[w.ids[i]] {
			continue
		}
		r.file[w.ids[i]] = i
		if err := w.fileRows(i, r); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// fileRows adds file i's rows to r: atomscan's, the other scanners', its
// jurors', and the jurors it no longer names.
//
// The LLM's description of a flagged artifact is not among those: a worker
// with no LLM sends none, nor does one whose call is still out (postdoc
// amends the result when it returns), so a flagged line without one says
// nothing of the LLM, and a stored description stands until a line that
// carries the LLM's opinion replaces it. A line that finds the artifact
// benign drops it, as it always did: the LLM is asked to explain a flagged
// verdict (no worker asks it of a benign one), so what it wrote explains a
// verdict this scan no longer reaches.
//
// Drift opinions describe a release pair. A scan that did not compare a
// pair leaves them and their original ruleset in place. A new comparison
// replaces the drift jurors together, including removing an omitted juror.
//
// An artifact whose stored verdict is kept (writer.kept) keeps its jurors with
// it; only the outside scanners, which speak for themselves, are added.
func (w *writer) fileRows(i int, r *verdictRows) error {
	if i == 0 && w.kept {
		return w.scannerRows(i, &r.lead)
	}
	if i > 0 && w.refresh[i] {
		return w.refreshMemberRows(i, r)
	}
	f := &w.files[i]
	if w.outcome[i].outcome == "ok" {
		// Only a scan that succeeded speaks for its jurors, and a member's
		// line only for the jurors a member's line can carry. A juror with
		// no row has nothing to remove: most members have none, and listing
		// every one cost a probe each.
		flagged := w.outcome[i].class == "hostile" || w.outcome[i].class == "suspicious"
		compared := i == 0 && (w.speaks(i, "drift_heuristic") || w.speaks(i, "drift_llm") || w.speaks(i, "drift_ml"))
		for name, scanner := range jurors {
			if name == "llm" && flagged || isDriftJuror(name) && !compared {
				continue
			}
			if !w.speaks(i, name) && (i == 0 || name == "floor" || name == "ml") && slices.Contains(w.stored[i], scanner) {
				r.gone.ids, r.gone.scanners = append(r.gone.ids, w.ids[i]), append(r.gone.scanners, scanner)
				r.gone.times = append(r.gone.times, w.formed(i))
			}
		}
	}
	if err := w.scannerRows(i, &r.lead); err != nil {
		return err
	}
	// What the scan says about itself rides on atomscan's row: the engine,
	// and the level it ran at when that is not the one implied. The worker
	// is logged with the result and not stored. So does the report's
	// molecule, which the feed groups and searches by without reading the
	// report (sameAs adds it alike).
	level := f.Scan.Level
	if level == impliedLevel {
		level = 0
	}
	formula, shape := moleculeOf(f.ReportLine)
	extra, err := json.Marshal(struct {
		Cutoff *uint16 `json:"cutoff,omitempty"`
		Engine string  `json:"eng,omitempty"`
		Mol    string  `json:"mol,omitempty"`
		Shape  string  `json:"shape,omitempty"`
		Level  int     `json:"level,omitempty"`
	}{f.Scan.PolicyCutoff(), f.Scan.Engine, formula, shape, level})
	if err != nil {
		return err
	}
	// Every report is compressed, though most are stored already: the
	// insert compares digests and keeps the stored copy when they match.
	var detail []byte
	if f.ReportLine != nil {
		detail = w.enc.EncodeAll(f.ReportLine, nil)
	}
	r.lead.add(w.ids[i], atomscan, string(f.Verdict), f.Scan.Ruleset, string(extra), w.formed(i), f.Report, detail)
	for name, opinion := range f.Jurors {
		if w.speaks(i, name) {
			r.held.add(w.ids[i], jurors[name], string(opinion), f.Scan.Ruleset, "{}", w.formed(i), nil, nil)
		}
	}
	return nil
}

// canStaticRefresh reports whether member i carries static analysis from a
// different ruleset worth applying while preserving its stored standalone
// verdict (writer.refresh).
func (w *writer) canStaticRefresh(i int, stored *storedOpinion) bool {
	f := &w.files[i]
	if f.Scan.Ruleset == "" || stored.ruleset == nil || *stored.ruleset == f.Scan.Ruleset {
		return false
	}
	return f.ReportLine != nil || f.Jurors["floor"] != nil || f.Jurors["ml"] != nil
}

// refreshMemberRows updates static jurors (floor, ml) and the cleave report
// (detail, digest, top, mol, shape) on a member whose standalone verdict is
// preserved (writer.refresh). Standalone verdict fields (outcome, class,
// fires_at, reason, by, llm_admission) and llm/drift juror rows stay intact.
func (w *writer) refreshMemberRows(i int, r *verdictRows) error {
	f := &w.files[i]
	for _, name := range []string{"floor", "ml"} {
		scanner := jurors[name]
		if w.speaks(i, name) {
			r.held.add(w.ids[i], scanner, string(f.Jurors[name]), f.Scan.Ruleset, "{}", w.formed(i), nil, nil)
		} else if slices.Contains(w.stored[i], scanner) {
			r.gone.ids, r.gone.scanners = append(r.gone.ids, w.ids[i]), append(r.gone.scanners, scanner)
			r.gone.times = append(r.gone.times, w.formed(i))
		}
	}
	if err := w.scannerRows(i, &r.lead); err != nil {
		return err
	}
	merged, err := w.mergedRefreshOpinion(i)
	if err != nil {
		return err
	}
	r.lead.add(w.ids[i], atomscan, merged.opinion, f.Scan.Ruleset, "{}", w.formed(i), merged.digest, merged.detail)
	return nil
}

type refreshOpinion struct {
	opinion string
	digest  []byte
	detail  []byte
}

// mergedRefreshOpinion builds an atomscan opinion for member i that preserves
// its stored standalone verdict and LLM metadata while refreshing report-derived
// fields (top findings, molecule, report digest/detail) from the newer ruleset.
func (w *writer) mergedRefreshOpinion(i int) (refreshOpinion, error) {
	f := &w.files[i]
	s := &w.storedAtom[i]
	merged := map[string]any{}
	if len(s.summary) > 0 {
		raw := map[string]json.RawMessage{}
		if err := json.Unmarshal(s.summary, &raw); err != nil {
			return refreshOpinion{}, fmt.Errorf("file %d: stored summary: %w", i, err)
		}
		for k, v := range raw {
			merged[k] = v
		}
	}
	merged["outcome"] = *s.outcome
	merged["class"] = *s.class
	if s.firesAt != nil {
		merged["fires_at"] = *s.firesAt
	}
	result := refreshOpinion{digest: s.digest}
	if f.ReportLine != nil {
		var incoming struct {
			Top json.RawMessage `json:"top"`
		}
		if err := json.Unmarshal(f.Verdict, &incoming); err != nil {
			return refreshOpinion{}, fmt.Errorf("file %d: verdict: %w", i, err)
		}
		if len(incoming.Top) > 0 && string(incoming.Top) != "null" && string(incoming.Top) != "[]" {
			merged["top"] = incoming.Top
		} else {
			delete(merged, "top")
		}
		if formula, shape := moleculeOf(f.ReportLine); shape != "" {
			merged["mol"], merged["shape"] = formula, shape
		} else {
			delete(merged, "mol")
			delete(merged, "shape")
		}
		result.digest = f.Report
		result.detail = w.enc.EncodeAll(f.ReportLine, nil)
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		return refreshOpinion{}, err
	}
	result.opinion = string(raw)
	return result, nil
}

// changing returns the files whose rows r would write: every judged file
// but those whose line is the stored opinion (sameAs), and the scanned
// artifact always.
func (w *writer) changing(r *verdictRows) map[int64]bool {
	ids := map[int64]bool{w.ids[0]: true}
	for id, i := range r.file {
		if !w.same[i] {
			ids[id] = true
		}
	}
	return ids
}

// lock takes the sample rows of the files a write will change: those whose
// opinion it writes (ids) and those whose type or size the scan sets (stale).
// It takes them in one statement, in digest order. A transaction that took
// some rows in one statement and the rest in another would hold a row while
// waiting for one of lower digest, which a writer that took them the other
// way round holds: a deadlock, and the production migration lost results to
// it until the two were one. It then reads those files again, so what read
// decides now stands until this write commits (another writer changing one
// holds the same lock), and sets the types and sizes the scan gives.
func (w *writer) lock(ctx context.Context, ids map[int64]bool) error {
	for _, i := range w.stale {
		ids[w.ids[i]] = true
	}
	locked := make([]int64, 0, len(ids))
	var idx []int
	for i, id := range w.ids {
		if ids[id] {
			locked, idx = append(locked, id), append(idx, i)
		}
	}
	if _, err := w.tx.Exec(ctx, `SELECT 1 FROM samples WHERE id = ANY($1) ORDER BY sha256 FOR NO KEY UPDATE`, locked); err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	stale, err := w.read(ctx, idx)
	if err != nil || len(stale) == 0 {
		return err
	}
	// A file hopper learned of before it was scanned (ingest knows a path, and
	// perhaps a size, not a type) takes its type and size from the scan.
	staleIDs, staleTypes, staleSizes := make([]int64, len(stale)), make([]string, len(stale)), make([]int64, len(stale))
	for j, i := range stale {
		staleIDs[j], staleTypes[j], staleSizes[j] = w.ids[i], w.files[i].Type, w.files[i].Size
	}
	tag, err := w.tx.Exec(ctx, `UPDATE samples s SET file_type = coalesce(nullif(u.type, ''), s.file_type),
			size_bytes = coalesce(s.size_bytes, nullif(u.size, 0))
		FROM unnest($1::bigint[], $2::text[], $3::bigint[]) AS u (id, type, size)
		WHERE s.id = u.id`, staleIDs, staleTypes, staleSizes)
	if err != nil {
		return fmt.Errorf("sample types: %w", err)
	}
	w.stats.Retyped = tag.RowsAffected()
	return nil
}

// reformed returns the members whose jurors r changes: their atomscan row is
// rewritten too, so its formed_at says when the whole opinion last changed,
// and a scan older than that (another archive's, holding the same member)
// changes none of it. Without this, a newer scan that dropped a member's
// juror and an older one that names it would undo each other on every pass.
// The scanned artifact needs none of this: its results are ordered by its
// lock (late).
func (w *writer) reformed(ctx context.Context, r *verdictRows) ([]int64, error) {
	rows, err := w.tx.Query(ctx, `SELECT DISTINCT x.sample_id FROM (
			SELECT u.sample_id FROM unnest($1::bigint[], $2::smallint[], $3::jsonb[]) AS u(sample_id, scanner_id, opinion)
			LEFT JOIN verdicts v ON v.sample_id = u.sample_id AND v.scanner_id = u.scanner_id
			WHERE v.sample_id IS NULL OR (v.outcome, v.class, v.fires_at, v.summary) IS DISTINCT FROM
			      (coalesce((u.opinion->>'outcome')::outcome, 'ok'), (u.opinion->>'class')::class,
			       (u.opinion->>'fires_at')::smallint, u.opinion - 'outcome' - 'class' - 'fires_at')
			UNION ALL
			SELECT g.sample_id FROM unnest($4::bigint[], $5::smallint[]) AS g(sample_id, scanner_id)
			JOIN verdicts v ON v.sample_id = g.sample_id AND v.scanner_id = g.scanner_id) x
		WHERE x.sample_id <> $8
		  AND NOT EXISTS (SELECT 1 FROM verdicts a WHERE a.sample_id = x.sample_id AND a.scanner_id = $6 AND a.formed_at > $7)`,
		r.held.ids, r.held.scanners, r.held.opinions, r.gone.ids, r.gone.scanners, atomscan, w.files[0].Scan.At, w.ids[0])
	if err != nil {
		return nil, fmt.Errorf("jurors: %w", err)
	}
	reformed, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return nil, fmt.Errorf("jurors: %w", err)
	}
	return reformed, nil
}

// lasting are the scanners whose last good row a failed scan leaves
// standing: atomscan, and the scanners that are not atomdrift's.
var lasting = func() []int16 {
	l := []int16{atomscan}
	for _, scanner := range outside {
		l = append(l, scanner)
	}
	slices.Sort(l)
	return l
}()

// scannerRows adds file i's rows from the scanners that are not atomdrift's.
// The engine rides beside the finding, as atomscan's does.
func (w *writer) scannerRows(i int, lead *opinionRows) error {
	for name, scanner := range outside {
		obj, has := w.files[i].Scanners[name]
		if !has {
			continue
		}
		found, err := scanresult.SplitScanner(name, obj)
		if err != nil {
			return fmt.Errorf("file %d: scanners: %s: %w", i, name, err) // Check passed it
		}
		extra, err := json.Marshal(struct {
			Engine string `json:"eng,omitempty"`
		}{found.Engine})
		if err != nil {
			return err
		}
		lead.add(w.ids[i], scanner, string(found.Opinion), found.Ruleset, string(extra), w.formed(i), nil, nil)
	}
	return nil
}

// impliedLevel is the level a scan ran at when atomscan's row does not say:
// L25, hopper.CriticalLevel when this was written. It is fixed, not the
// deployed default, so a row keeps its meaning when the default moves.
const impliedLevel = 25

// speaks reports whether file i's line has juror name state an opinion to
// store. A member's floor or ml juror that finds nothing (benign, firing at
// no level) is left unstored, as if the line had not named it: it says no
// more than atomscan's own benign row, and nearly every member says it. A
// file scanned on its own keeps it, since the triage queues read the model's
// score of the files they hand out (store/triage.go).
func (w *writer) speaks(i int, name string) bool {
	opinion, has := w.files[i].Jurors[name]
	if has && isDriftJuror(name) {
		var o struct {
			Outcome string `json:"outcome"`
		}
		return json.Unmarshal(opinion, &o) == nil && cmp.Or(o.Outcome, "ok") == "ok"
	}
	if !has || i == 0 || w.scanned[i] || (name != "floor" && name != "ml") {
		return has
	}
	var o struct {
		FiresAt *int   `json:"fires_at"`
		Class   string `json:"class"`
	}
	quiet := json.Unmarshal(opinion, &o) == nil && o.Class == "benign" && (o.FiresAt == nil || *o.FiresAt < 0)
	return !quiet
}

// opinionRows are verdict rows to store, column by column.
type opinionRows struct {
	ids      []int64
	scanners []int16
	opinions []string // the scanner's object, outcome and class included
	rulesets []string
	extras   []string // what rides beside the opinion in summary (the engine)
	times    []time.Time
	digests  [][]byte // the report's, or nil
	details  [][]byte // the report, compressed, or nil
}

func (o *opinionRows) add(id int64, scanner int16, opinion, ruleset, extra string, at time.Time, digest, detail []byte) {
	o.ids, o.scanners, o.opinions = append(o.ids, id), append(o.scanners, scanner), append(o.opinions, opinion)
	o.rulesets, o.extras = append(o.rulesets, ruleset), append(o.extras, extra)
	o.times, o.digests, o.details = append(o.times, at), append(o.digests, digest), append(o.details, detail)
}

// upsertRows is the rows an upsert stores, each opinion split into its
// columns, beside the stored row (v). Its parameters are upsert's:
// $1–$7 and $11 the rows, $8 lasting, $9 atomscan, $10 reformed.
const upsertRows = `FROM (SELECT u.sample_id, u.scanner_id, coalesce((u.opinion->>'outcome')::outcome, 'ok') AS outcome,
	             (u.opinion->>'class')::class AS class, (u.opinion->>'fires_at')::smallint AS fires_at,
	             u.ruleset, u.at, u.digest, u.detail,
	             (u.opinion - 'outcome' - 'class' - 'fires_at') || u.extra AS summary
	      FROM unnest($1::bigint[], $2::smallint[], $3::jsonb[], $4::text[], $5::timestamptz[], $6::bytea[], $7::jsonb[], $11::bytea[])
	          AS u(sample_id, scanner_id, opinion, ruleset, at, digest, extra, detail)) u
	LEFT JOIN verdicts v ON v.sample_id = u.sample_id AND v.scanner_id = u.scanner_id`

// upsertChanged keeps the rows of upsertRows that would change the stored
// row (upsert). sameAs is its Go form for a line that writes nothing.
const upsertChanged = `NOT EXISTS (SELECT 1 FROM verdicts a WHERE a.sample_id = u.sample_id AND a.scanner_id = $9 AND a.formed_at > u.at)
	AND (v.sample_id IS NULL
	  OR ((v.scanner_id <> ALL($8) OR u.outcome = 'ok' OR v.outcome <> 'ok') AND v.formed_at <= u.at
	      AND ((v.outcome, v.class, v.fires_at, v.digest, v.summary - 'eng')
	           IS DISTINCT FROM (u.outcome, u.class, u.fires_at, u.digest, u.summary - 'eng')
	           OR (v.formed_at < u.at AND (v.ruleset <> u.ruleset OR v.formed_at < u.at - ` + refreshAge + `))
	           OR (u.scanner_id = $9 AND u.sample_id = ANY($10)))))`

// refreshAge is how old a stored opinion may grow before a newer scan that
// agrees with it, under the same ruleset, writes its own time on the row:
// scan's DEFAULT_MAX_AGE_DAYS, the age past which it stops trusting a
// benign verdict from hopper in place of analyzing the bytes again.
// Hours, not days: a day across a change of clocks is not 24 hours, and
// sameAs must draw the same line.
const refreshAge = `interval '720 hours'`

// refreshWindow is refreshAge for Go's comparisons (sameAs).
const refreshWindow = 720 * time.Hour

// upsert writes the rows of o that differ from the stored ones, and the
// atomscan rows of the files in reformed whatever they hold (their jurors
// change). A newer scan that agrees with a row refreshes it, writing its
// own time, ruleset and engine, when the row's ruleset differs or the row is
// older than refreshAge; within that, agreeing writes nothing. This is the
// rule scan applies before trusting hopper's verdict on a dependency (the
// same analyzer, or a verdict at most 30 days old), and it keeps formed_at
// the time of the newest scan that formed or confirmed the opinion, to that
// grain. Without it, a newer scan that agreed left no trace, and an older
// scan's different reading, arriving after it, replaced the newer one (seen
// in the migration rehearsal: a member read alike on Sep 29 and Nov 7 kept
// Oct 18's reading, from another engine; TestWriteAgreeingNewerScanRefreshes).
// A row is never replaced by a scan older than its file's
// opinion, and a failed scan never replaces a scanner in lasting's good
// row. Rows that would not change are left out before the insert, since a
// conflict clause whose WHERE is false still locks the row; the same test
// in the conflict clause covers a row another writer changed meanwhile.
// A row whose digest is unchanged keeps its stored report, so a large one in
// TOAST is not written again. written, if given, is told of each atomscan
// row written, with the severity a lookup was served from it before (nil
// for a new row) and is served now (servedClassSQL).
// upsert returns how many rows it wrote.
func (w *writer) upsert(ctx context.Context, o *opinionRows, reformed []int64,
	written func(id int64, oldDigest []byte, rose bool, class, from *string, to string),
) (int64, error) {
	if len(o.ids) == 0 {
		return 0, nil
	}
	rows, err := w.tx.Query(ctx, `INSERT INTO verdicts
			(sample_id, formed_at, outcome, class, scanner_id, fires_at, ruleset, digest, summary, detail)
		SELECT u.sample_id, u.at, u.outcome, u.class, u.scanner_id, u.fires_at, u.ruleset, u.digest, u.summary, u.detail
		`+upsertRows+`
		WHERE `+upsertChanged+`
		ORDER BY u.sample_id, u.scanner_id
		ON CONFLICT (sample_id, scanner_id) DO UPDATE SET
			formed_at = EXCLUDED.formed_at, outcome = EXCLUDED.outcome, class = EXCLUDED.class,
			fires_at = EXCLUDED.fires_at, ruleset = EXCLUDED.ruleset, digest = EXCLUDED.digest, summary = EXCLUDED.summary,
			detail = CASE WHEN verdicts.digest IS NOT DISTINCT FROM EXCLUDED.digest THEN verdicts.detail ELSE EXCLUDED.detail END
		WHERE (verdicts.scanner_id <> ALL($8) OR EXCLUDED.outcome = 'ok' OR verdicts.outcome <> 'ok')
		  AND verdicts.formed_at <= EXCLUDED.formed_at
		  AND ((verdicts.outcome, verdicts.class, verdicts.fires_at, verdicts.digest, verdicts.summary - 'eng')
		       IS DISTINCT FROM (EXCLUDED.outcome, EXCLUDED.class, EXCLUDED.fires_at, EXCLUDED.digest, EXCLUDED.summary - 'eng')
		       OR (verdicts.formed_at < EXCLUDED.formed_at
		           AND (verdicts.ruleset <> EXCLUDED.ruleset OR verdicts.formed_at < EXCLUDED.formed_at - `+refreshAge+`))
		       OR (EXCLUDED.scanner_id = $9 AND EXCLUDED.sample_id = ANY($10)))
		RETURNING sample_id, scanner_id, old.digest, coalesce(class > old.class, false), class::text,
			CASE WHEN old.sample_id IS NOT NULL THEN `+servedClassSQL("old")+` END, `+servedClassSQL("new"),
		o.ids, o.scanners, o.opinions, o.rulesets, o.times, o.digests, o.extras, lasting, atomscan, reformed, o.details)
	if err != nil {
		return 0, err
	}
	var (
		id      int64
		scanner int16
		old     []byte
		rose    bool
		class   *string
		from    *string
		to      string
	)
	tag, err := pgx.ForEachRow(rows, []any{&id, &scanner, &old, &rose, &class, &from, &to}, func() error {
		if written != nil && scanner == atomscan {
			written(id, old, rose, class, from, to)
		}
		return nil
	})
	return tag.RowsAffected(), err
}

// claims stores what each file says it is where that differs from what is
// stored, and forgets the claim of a file a scan read and found to make none.
// A member that holds a verdict from a scan of its own is left alone here as
// it is in verdicts. Rows are taken in id order.
func (w *writer) claims(ctx context.Context) error {
	var (
		ids, gone                []int64
		names, versions, signers []string
		idents                   []string
	)
	for i := range w.files {
		f := &w.files[i]
		switch {
		case f.Ident == nil, i > 0 && (w.own[i] || w.settled[i] || w.thinner[i]):
		case string(f.Ident) == "null":
			gone = append(gone, w.ids[i])
		default:
			c, err := scanresult.ClaimOf(f.Ident)
			if err != nil {
				return fmt.Errorf("file %d: ident: %w", i, err) // Check passed it
			}
			ids, idents = append(ids, w.ids[i]), append(idents, string(f.Ident))
			names, versions, signers = append(names, c.Name), append(versions, c.Version), append(signers, c.Signer)
		}
	}
	if len(ids) > 0 {
		// Unchanged rows are left out before the insert: a conflict clause
		// whose WHERE is false still locks the row.
		tag, err := w.tx.Exec(ctx, `INSERT INTO claims (sample_id, name, version, signer, ident)
			SELECT u.id, u.name, u.version, u.signer, u.ident
			FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[], $5::jsonb[])
				AS u(id, name, version, signer, ident)
			LEFT JOIN claims c ON c.sample_id = u.id
			WHERE c.sample_id IS NULL OR c.ident <> u.ident
			ORDER BY u.id
			ON CONFLICT (sample_id) DO UPDATE SET
				name = EXCLUDED.name, version = EXCLUDED.version, signer = EXCLUDED.signer, ident = EXCLUDED.ident
			WHERE claims.ident <> EXCLUDED.ident`, ids, names, versions, signers, idents)
		if err != nil {
			return fmt.Errorf("claims: %w", err)
		}
		w.stats.Claims = tag.RowsAffected()
	}
	if len(gone) > 0 {
		tag, err := w.tx.Exec(ctx, `DELETE FROM claims d USING (
				SELECT sample_id FROM claims WHERE sample_id = ANY($1) ORDER BY sample_id FOR UPDATE) k
			WHERE d.sample_id = k.sample_id`, gone)
		if err != nil {
			return fmt.Errorf("stale claims: %w", err)
		}
		w.stats.ClaimsRemoved = tag.RowsAffected()
	}
	return nil
}

// contents writes the member list of each file that states one. A list is
// stored in path order, so the same members always compare equal. The list
// may omit files because of the upload cap, so each member keeps its own
// verdicts, report, claim and member list when it drops out.
//
// The scanned artifact's own list is replaced as its verdict is: late has
// already refused an older scan of it. A member's list is replaced only by a
// strictly newer scan's, the first of two from the same instant standing, as
// its opinion is. The list's own time decides, not its file's verdict: a scan
// can form a newer opinion of a file without listing what is inside it, and
// that says nothing about the members.
func (w *writer) contents(ctx context.Context) error {
	// Parents are taken in id order so two writers cannot deadlock.
	order := make([]int, 0, len(w.files))
	for i := range w.files {
		if w.files[i].Children != nil {
			order = append(order, i)
		}
	}
	slices.SortFunc(order, func(a, b int) int { return cmp.Compare(w.ids[a], w.ids[b]) })
	at := w.files[0].Scan.At
	batch := &pgx.Batch{}
	for _, i := range order {
		f := &w.files[i]
		if len(f.Children) == 0 {
			batch.Queue(`UPDATE contents SET child_ids = '{}', paths = '{}', listed_at = $2
				WHERE parent_id = $1 AND (listed_at < $2 OR ($3 AND listed_at = $2)) AND cardinality(child_ids) > 0`, w.ids[i], at, i == 0)
			continue
		}
		type member struct {
			path string
			id   int64
		}
		list := make([]member, len(f.Children))
		for j, child := range f.Children {
			list[j] = member{f.Paths[j], w.ids[child]}
		}
		slices.SortFunc(list, func(a, b member) int { return cmp.Or(cmp.Compare(a.path, b.path), cmp.Compare(a.id, b.id)) })
		children, paths := make([]int64, len(list)), make([]string, len(list))
		for j, m := range list {
			children[j], paths[j] = m.id, m.path
		}
		// Skip unchanged lists and lists from a newer scan before the insert
		// to avoid locking their rows.
		batch.Queue(`INSERT INTO contents (parent_id, listed_at, child_ids, paths)
			SELECT $1, $4, $2, $3 WHERE NOT EXISTS (SELECT 1 FROM contents WHERE parent_id = $1
				AND (listed_at > $4 OR (listed_at = $4 AND NOT $5) OR (child_ids = $2 AND paths = $3)))
			ON CONFLICT (parent_id) DO UPDATE
				SET listed_at = EXCLUDED.listed_at, child_ids = EXCLUDED.child_ids, paths = EXCLUDED.paths
			WHERE (contents.listed_at < EXCLUDED.listed_at OR ($5 AND contents.listed_at = EXCLUDED.listed_at))
			  AND (contents.child_ids, contents.paths) IS DISTINCT FROM (EXCLUDED.child_ids, EXCLUDED.paths)`,
			w.ids[i], children, paths, at, i == 0)
	}
	if batch.Len() == 0 {
		return nil
	}
	results := w.tx.SendBatch(ctx, batch)
	for range batch.Len() {
		tag, err := results.Exec()
		if err != nil {
			return errors.Join(fmt.Errorf("contents: %w", err), results.Close())
		}
		w.stats.Contents += tag.RowsAffected()
	}
	if err := results.Close(); err != nil {
		return fmt.Errorf("contents: %w", err)
	}
	return nil
}

// refs replaces the references of each file that states them. Package names
// are spelled the way hopper spells a sample's name, so that a ref and the
// release it names meet on the same interned name.
func (w *writer) refs(ctx context.Context) error {
	var (
		holders, samples           []int64
		names, versions, requested []string
		kinds                      []string
		fetched                    [][]byte
	)
	for i := range w.files {
		if w.files[i].Refs == nil {
			continue
		}
		holders = append(holders, w.ids[i])
		for _, r := range w.files[i].Refs {
			r.Name = NameOf(r.Name)
			var sum []byte
			if r.SHA256 != "" {
				sum, _ = hex.DecodeString(r.SHA256) //nolint:errcheck // Check has seen that it is a sha256
			}
			samples, names, versions = append(samples, w.ids[i]), append(names, r.Name), append(versions, r.Version)
			kinds, requested, fetched = append(kinds, r.Kind), append(requested, r.Requested), append(fetched, sum)
		}
	}
	if len(holders) == 0 {
		return nil
	}
	if err := intern(ctx, w.tx, names); err != nil {
		return err
	}
	// incoming is the stated references with their names resolved to ids.
	const incoming = `(SELECT u.sample_id, n.id AS name_id, u.version, u.kind::ref_kind AS kind, u.requested, u.fetched
		FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[], $5::text[], $6::bytea[])
			AS u(sample_id, name, version, kind, requested, fetched)
		JOIN names n ON n.name = u.name)`
	args := []any{samples, names, versions, kinds, requested, fetched}
	tag, err := w.tx.Exec(ctx, `DELETE FROM refs r WHERE r.sample_id = ANY($7)
		AND NOT EXISTS (SELECT 1 FROM `+incoming+` k
		                WHERE (k.sample_id, k.name_id, k.version, k.kind) = (r.sample_id, r.name_id, r.version, r.kind))`,
		append(args, holders)...)
	if err != nil {
		return fmt.Errorf("stale refs: %w", err)
	}
	w.stats.RefsRemoved = tag.RowsAffected()
	// Two declarations bound to one version are one ref; which constraint it
	// keeps is fixed by the order, so a repeat of the same result writes
	// nothing.
	// An unchanged ref is left out before the insert, so it is neither
	// written nor locked.
	tag, err = w.tx.Exec(ctx, `INSERT INTO refs (sample_id, name_id, version, kind, requested, fetched)
		SELECT k.sample_id, k.name_id, k.version, k.kind, k.requested, k.fetched
		FROM (SELECT DISTINCT ON (k.sample_id, k.name_id, k.version, k.kind) k.*
		      FROM `+incoming+` k
		      ORDER BY k.sample_id, k.name_id, k.version, k.kind, k.requested, k.fetched NULLS LAST) k
		LEFT JOIN refs r ON (r.sample_id, r.name_id, r.version, r.kind) = (k.sample_id, k.name_id, k.version, k.kind)
		WHERE r.sample_id IS NULL OR (r.requested, r.fetched) IS DISTINCT FROM (k.requested, k.fetched)
		ORDER BY k.sample_id, k.name_id, k.version, k.kind
		ON CONFLICT (sample_id, name_id, version, kind) DO UPDATE SET
			requested = EXCLUDED.requested, fetched = EXCLUDED.fetched
		WHERE (refs.requested, refs.fetched) IS DISTINCT FROM (EXCLUDED.requested, EXCLUDED.fetched)`, args...)
	if err != nil {
		return fmt.Errorf("refs: %w", err)
	}
	w.stats.Refs = tag.RowsAffected()
	return nil
}

// intern makes sure every name has a row. Names already stored are left out
// before the insert, so a known name neither locks a row nor burns an id.
func intern(ctx context.Context, tx pgx.Tx, names []string) error {
	if _, err := tx.Exec(ctx, `INSERT INTO names (name)
		SELECT DISTINCT n FROM unnest($1::text[]) AS n
		WHERE n <> '' AND NOT EXISTS (SELECT 1 FROM names WHERE name = n)
		ORDER BY n
		ON CONFLICT (name) DO NOTHING`, names); err != nil {
		return fmt.Errorf("names: %w", err)
	}
	return nil
}
