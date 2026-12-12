package store

import (
	"strings"
	"testing"
	"time"
)

// Health reads arrivals, scans, the queue and the acquirers' backlog from
// the verdict tables.
func TestHealth(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	before := time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC) // the archive fixture scans at 15:00 that day
	h, err := st.Health(ctx, before, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !h.LatestArrived.IsZero() || !h.LatestScanned.IsZero() || len(h.Queued) != 0 || h.SightedWait != 0 {
		t.Errorf("empty store health %+v, want nothing", h)
	}

	archive().write(ctx, t, st)
	ingest(ctx, t, st, QueueNew,
		Arrival{SHA256: digestOf("package bytes"), Size: 4000, Path: "incoming/pkg.tgz"},
		Arrival{SHA256: digestOf("unscanned"), Size: 10, Path: "incoming/unscanned"})
	if _, err := st.AddSightings(ctx, []Sighting{{Source: "osv", Subject: "pkg:npm/evil", Claim: "malicious", Basis: "reviewed"}}); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.ClaimAcquisition(ctx, "https://example.test/evil.tgz", time.Hour); err != nil || !ok {
		t.Fatalf("claim: %v, %v", ok, err)
	}
	if err := st.SetPopular(ctx, []Popular{{Name: "pkg:npm/left-pad", Ecosystem: "npm", Source: "top", Rank: 1}}); err != nil {
		t.Fatal(err)
	}

	h, err = st.Health(ctx, before, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if h.LatestArrived.IsZero() || h.LatestScanned.IsZero() {
		t.Errorf("latest arrived %v, scanned %v; want both", h.LatestArrived, h.LatestScanned)
	}
	if h.Depths[QueueNew] != 1 {
		t.Errorf("depths %v, want the unscanned file queued", h.Depths)
	}
	if h.Queued[QueueNew] != 1 || len(h.Queued) != 1 {
		t.Errorf("queued since %v: %v, want the unscanned file, queued since", before, h.Queued)
	}
	// A file queued before the time asked for is waiting, but did not arrive
	// since.
	if h, err := st.Health(ctx, time.Now().Add(time.Hour), time.Now()); err != nil || len(h.Queued) != 0 || h.Depths[QueueNew] != 1 {
		t.Errorf("queued since an hour ahead: %v, depths %v, %v; want nothing arrived and the file still waiting", h.Queued, h.Depths, err)
	}
	if h.OldestUnacquired.IsZero() || h.Unfinished != 1 || h.Popular != 1 {
		t.Errorf("unacquired since %v, unfinished %d, popular %d", h.OldestUnacquired, h.Unfinished, h.Popular)
	}
	// A digest claim is owed a try only when hopper holds the bytes it names.
	held, unheld := hexOf(digestOf("package bytes")), hexOf(digestOf("bytes nobody has"))
	if _, err := st.AddSightings(ctx, []Sighting{
		{Source: "osv", Subject: held, Claim: "malicious", Basis: "reviewed"},
		{Source: "osv", Subject: unheld, Claim: "malicious", Basis: "reviewed"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE sightings SET first_seen = now() - CASE subject WHEN $1 THEN interval '2 days' ELSE interval '3 days' END
		WHERE subject IN ($1, $2)`, held, unheld); err != nil {
		t.Fatal(err)
	}
	if h, err := st.Health(ctx, before, time.Now()); err != nil || time.Since(h.OldestUnacquired).Round(time.Hour) != 48*time.Hour {
		t.Errorf("unacquired since %v, %v; want the held digest's claim two days ago, not the unheld one's three", h.OldestUnacquired, err)
	}

	w, err := st.Work(ctx, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Backlogs) != 1 || w.Backlogs[0].Queued != 1 || w.Backlogs[0].Source != "" {
		t.Errorf("backlogs %+v, want the one queued file", w.Backlogs)
	}
	if len(w.Waiting) != 1 || w.Waiting[0].Path != "incoming/unscanned" || w.Waiting[0].QueuedFor == nil {
		t.Errorf("waiting %+v, want the unscanned file", w.Waiting)
	}
	if len(w.Scanned) != 1 || w.Scanned[0].Class != "hostile" || w.Scanned[0].Path != "incoming/pkg.tgz" {
		t.Errorf("scanned %+v, want the archive at its path", w.Scanned)
	}
	if len(w.Arrived) != 2 {
		t.Errorf("arrived %+v, want both files with a path", w.Arrived)
	}
	if n, err := st.Watermark(ctx); err != nil || n < 3 {
		t.Errorf("watermark %d, %v", n, err)
	}
	// The member judged inside the archive counts as analyzed too, though it
	// was never scanned on its own.
	if _, err := st.pool.Exec(ctx, `ANALYZE verdicts`); err != nil {
		t.Fatal(err)
	}
	if n, err := st.Analyzed(ctx); err != nil || n != 2 {
		t.Errorf("analyzed %d, %v; want the archive and its member", n, err)
	}

	// A cited file whose scan failed 8 times is never handed out again. It
	// is stuck, and its age in the scan queue is no wait for judgement: on
	// 2026-11-22 six such rows paged as a six-day sighted-pinned wait.
	stuck := digestOf("cited, stuck")
	ingest(ctx, t, st, QueueSighted, Arrival{SHA256: stuck, Size: 10, Path: "incoming/stuck"})
	if _, err := st.pool.Exec(ctx, `UPDATE queue SET attempts = 8, queued_at = now() - interval '6 days'
		WHERE sample_id = (SELECT id FROM samples WHERE sha256 = $1)`, stuck); err != nil {
		t.Fatal(err)
	}
	h, err = st.Health(ctx, before, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if h.Stuck != 1 || h.SightedWait != 0 || h.Depths[QueueSighted] != 0 {
		t.Errorf("stuck %d, sighted wait %v, sighted depth %d; want the row counted as stuck and nowhere else",
			h.Stuck, h.SightedWait, h.Depths[QueueSighted])
	}
}

// A result reports the queued scans it completed, each with the priority it
// was queued at, which says whether it was a first scan or a rescan: the
// store keeps only a file's latest scan, so how long ago a file arrived
// cannot tell them apart, and with a weeks-deep first-scan queue nearly every
// first scan is of a file older than any rate window.
func TestCompletedScans(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	pkg, script := digestOf("package bytes"), digestOf("script bytes")
	// Both the archive and the script inside it wait on first scans, the
	// script in its own right.
	ingest(ctx, t, st, QueueNew,
		Arrival{SHA256: pkg, Size: 4000, Path: "incoming/pkg.tgz"},
		Arrival{SHA256: script, Size: 300, Path: "incoming/install.js"})
	if _, err := st.pool.Exec(ctx, `UPDATE queue SET queued_at = now() - interval '3 weeks'`); err != nil {
		t.Fatal(err)
	}

	r := archive()
	failed := &result{header: strings.Replace(r.header, `"files":2`, `"files":1`, 1), files: []map[string]any{{
		"sha256": hexOf(pkg), "size": 4000, "type": "npm",
		"verdict": map[string]any{"outcome": "error", "error": "too many open files"},
	}}}
	if got := failed.write(ctx, t, st); len(got.Completed) != 0 {
		t.Errorf("a failed scan completed %+v; want none, its file still waits", got.Completed)
	}

	got := r.write(ctx, t, st).Completed
	if len(got) != 2 {
		t.Fatalf("completed %+v, want the archive and its member", got)
	}
	for _, c := range got {
		if c.Priority != QueueNew || c.Priority.IsRescan() || time.Since(c.QueuedAt) < 20*24*time.Hour {
			t.Errorf("completed %+v (rescan %v); want a first scan queued three weeks ago", c, c.Priority.IsRescan())
		}
		if c.From != "" && c.From != "none" {
			t.Errorf("completed %+v; a first scan has no class to change from, at most a failed scan's none", c)
		}
	}

	// Scanned again because its verdict went stale: a rescan, of a file
	// queued just now.
	enqueue(ctx, t, st, QueueStale, pkg)
	r.header = strings.NewReplacer(`"ruleset":"r1"`, `"ruleset":"r2"`, "T15:00:00Z", "T16:00:00Z").Replace(r.header)
	got = r.write(ctx, t, st).Completed
	if len(got) != 1 || got[0].Priority != QueueStale || !got[0].Priority.IsRescan() || time.Since(got[0].QueuedAt) > time.Hour {
		t.Errorf("completed %+v; want the one stale rescan, queued just now", got)
	}
	if len(got) == 1 && (got[0].From != "" || got[0].To != "") {
		t.Errorf("completed %+v; a rescan that agrees changes no served class", got[0])
	}

	// A rescan that clears the archive says so: hostile to benign.
	enqueue(ctx, t, st, QueueStale, pkg)
	cleared := archive()
	cleared.header = strings.NewReplacer(`"ruleset":"r1"`, `"ruleset":"r3"`, "T15:00:00Z", "T16:30:00Z").Replace(cleared.header)
	cleared.files[0]["verdict"] = map[string]any{"outcome": "ok", "class": "benign", "fires_at": -1, "by": "floor"}
	cleared.files[0]["floor"] = map[string]any{"class": "benign", "fires_at": -1}
	got = cleared.write(ctx, t, st).Completed
	if len(got) != 1 || got[0].Priority != QueueStale || got[0].From != "hostile" || got[0].To != "benign" {
		t.Errorf("completed %+v; want the stale rescan, hostile to benign", got)
	}

	// A scan of a file nobody queued completes nothing.
	r.header = strings.Replace(r.header, "T16:00:00Z", "T17:00:00Z", 1)
	if got := r.write(ctx, t, st).Completed; len(got) != 0 {
		t.Errorf("completed %+v; want none", got)
	}
}

// Every queue level and sweep rank has a name of its own, which dashboards
// query: a level added without one would be counted as "other".
func TestQueueNames(t *testing.T) {
	levels := []Priority{
		QueueSighted, QueueUpload, QueueCompromised, QueueRequested,
		QueueDescribe, QueueBigArchive, QueueNew, QueueRepair, QueueStale,
	}
	seen := map[string]bool{}
	for _, p := range levels {
		if name := p.String(); name == "other" || seen[name] {
			t.Errorf("priority %d named %q, want a name of its own", p, name)
		} else {
			seen[name] = true
		}
	}
	if got := Priority(99).String(); got != "other" {
		t.Errorf("Priority(99) = %q, want other", got)
	}
	ranks := map[string]bool{}
	for i := range flaggedRanks {
		ranks[FlaggedRank(i)] = true
	}
	if len(ranks) != len(flaggedRanks) || FlaggedRank(0) != "hostile_unlabeled_purl" || FlaggedRank(len(flaggedRanks)) != "none" {
		t.Errorf("flagged ranks %v: want %d distinct names, the first hostile_unlabeled_purl", ranks, len(flaggedRanks))
	}
	if StaleRank(0) != "purl" || StaleRank(1) != "other" || StaleRank(-1) != "none" {
		t.Errorf("age ranks %q %q %q, want purl other none", StaleRank(0), StaleRank(1), StaleRank(-1))
	}
}

// Every priority is a first scan but the ones that queue a file again.
func TestPriorityIsRescan(t *testing.T) {
	for p, want := range map[Priority]bool{
		QueueSighted: false, QueueUpload: false, QueueCompromised: false, QueueBigArchive: false, QueueNew: false,
		QueueRequested: true, QueueDescribe: true, QueueRepair: true, QueueStale: true,
	} {
		if got := p.IsRescan(); got != want {
			t.Errorf("Priority(%d).IsRescan() = %v, want %v", p, got, want)
		}
	}
}
