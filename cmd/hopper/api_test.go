package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/atomdrift-project/hopper"
	"github.com/klauspost/compress/zstd"
)

func TestWorkerTrackerClaimAndRelease(t *testing.T) {
	wt := newWorkerTracker()
	cands := []hopper.ClaimJob{
		{SHA256: "a", Path: "p/a"},
		{SHA256: "b", Path: "p/b"},
		{SHA256: "c", Path: "p/c"},
	}

	got := wt.tryClaimBatch(cands, "w1", time.Minute, 10)
	if len(got) != 3 {
		t.Fatalf("first claim: got %d, want 3", len(got))
	}

	// Re-claim while w1's hold is fresh: w2 should get nothing.
	got = wt.tryClaimBatch(cands, "w2", time.Minute, 10)
	if len(got) != 0 {
		t.Fatalf("w2 saw held claims as available: %+v", got)
	}

	// w1 finishes "a"; w2 can now take it.
	wt.release("a")
	got = wt.tryClaimBatch(cands, "w2", time.Minute, 10)
	if len(got) != 1 || got[0].SHA256 != "a" {
		t.Fatalf("after release: got %+v, want [{a ...}]", got)
	}
}

func TestWorkerTrackerClaimExpiry(t *testing.T) {
	wt := newWorkerTracker()
	cands := []hopper.ClaimJob{{SHA256: "exp1", Path: "p/x"}}

	if got := wt.tryClaimBatch(cands, "w1", time.Minute, 1); len(got) != 1 {
		t.Fatalf("first claim: got %d, want 1", len(got))
	}
	// A claim's lease is fixed at claim time, so a fresh hold can't be stolen.
	if got := wt.tryClaimBatch(cands, "w2", time.Minute, 1); len(got) != 0 {
		t.Fatalf("w2 stole a fresh claim: %+v", got)
	}

	// Age w1's hold past its lease; now w2 re-issues it and the active-claim
	// accounting moves across.
	wt.mu.Lock()
	c := wt.claims["exp1"]
	c.at = time.Now().Add(-2 * time.Minute)
	wt.claims["exp1"] = c
	wt.mu.Unlock()

	got := wt.tryClaimBatch(cands, "w2", time.Minute, 1)
	if len(got) != 1 || got[0].SHA256 != "exp1" {
		t.Fatalf("expired steal: got %+v, want [{exp1 ...}]", got)
	}
	if wt.activeClaims("w1") != 0 || wt.activeClaims("w2") != 1 {
		t.Fatalf("active claims after steal: w1=%d w2=%d, want 0/1", wt.activeClaims("w1"), wt.activeClaims("w2"))
	}
}

func TestClaimLease(t *testing.T) {
	if got := claimLease(claimExpiry, 4*(1<<20)); got != claimExpiry {
		t.Errorf("small (4 MiB) sample lease = %v, want base %v", got, claimExpiry)
	}
	iso := claimLease(claimExpiry, 13*(1<<30)) // 13 GiB
	if iso <= claimExpiry {
		t.Errorf("13 GiB ISO lease = %v, want > base %v", iso, claimExpiry)
	}
	if iso > maxClaimLease {
		t.Errorf("13 GiB ISO lease = %v, want <= cap %v", iso, maxClaimLease)
	}
	if got := claimLease(claimExpiry, 1<<50); got != maxClaimLease {
		t.Errorf("pathological sample lease = %v, want cap %v", got, maxClaimLease)
	}
}

// TestBigArchiveClaimSurvivesBaseExpiry is the regression guard for the fix: a
// multi-GB archive still being scanned must not be stealable just because the
// base 30-minute lease elapsed, while an ordinary sample still is.
func TestBigArchiveClaimSurvivesBaseExpiry(t *testing.T) {
	wt := newWorkerTracker()
	cands := []hopper.ClaimJob{{SHA256: "iso", Path: "p/iso", SizeBytes: 13 * (1 << 30)}}
	if got := wt.tryClaimBatch(cands, "w1", claimExpiry, 1); len(got) != 1 {
		t.Fatalf("claim: got %d, want 1", len(got))
	}
	// Age the claim past the base lease but within its size-scaled lease.
	wt.mu.Lock()
	for sha, c := range wt.claims {
		c.at = time.Now().Add(-(claimExpiry + 10*time.Minute))
		wt.claims[sha] = c
	}
	wt.mu.Unlock()
	if got := wt.tryClaimBatch(cands, "w2", claimExpiry, 1); len(got) != 0 {
		t.Fatalf("w2 stole a big archive still within its lease: %+v", got)
	}

	// A same-age ordinary sample (no size) is past its base lease and stealable.
	small := []hopper.ClaimJob{{SHA256: "small", Path: "p/s"}}
	wt.tryClaimBatch(small, "w1", claimExpiry, 1)
	wt.mu.Lock()
	c := wt.claims["small"]
	c.at = time.Now().Add(-(claimExpiry + time.Minute))
	wt.claims["small"] = c
	wt.mu.Unlock()
	if got := wt.tryClaimBatch(small, "w2", claimExpiry, 1); len(got) != 1 {
		t.Fatalf("w2 could not steal an expired small claim: %+v", got)
	}
}

// TestRenewClaimsExtendsLease covers the multi-hour-scan fix: a worker
// heartbeating about an in-progress sha keeps its claim indefinitely, while a
// non-owner's heartbeat can't extend (or steal) it.
func TestRenewClaimsExtendsLease(t *testing.T) {
	wt := newWorkerTracker()
	cands := []hopper.ClaimJob{{SHA256: "iso", Path: "p", SizeBytes: 13 << 30}}
	if got := wt.tryClaimBatch(cands, "w1", claimExpiry, 1); len(got) != 1 {
		t.Fatalf("setup claim: got %d, want 1", len(got))
	}
	age := func(d time.Duration) {
		wt.mu.Lock()
		c := wt.claims["iso"]
		c.at = time.Now().Add(d)
		wt.claims["iso"] = c
		wt.mu.Unlock()
	}

	// Past even the 2h lease cap, but the owner's heartbeat renews it → not stealable.
	age(-3 * time.Hour)
	wt.renewClaims("w1", []string{"iso"}, time.Now())
	if got := wt.tryClaimBatch(cands, "w2", claimExpiry, 1); len(got) != 0 {
		t.Fatalf("renewed claim was stolen: %+v", got)
	}

	// A non-owner's renewal is ignored; once truly stale, the claim is reclaimable.
	age(-3 * time.Hour)
	wt.renewClaims("w2", []string{"iso"}, time.Now())
	if got := wt.tryClaimBatch(cands, "w2", claimExpiry, 1); len(got) != 1 || got[0].SHA256 != "iso" {
		t.Fatalf("stale claim not reclaimable after non-owner renew: %+v", got)
	}
}

func TestWorkerTrackerClaimLimitPrunesExpiredClaims(t *testing.T) {
	wt := newWorkerTracker()
	cands := make([]hopper.ClaimJob, maxClaimCount)
	for i := range cands {
		cands[i] = hopper.ClaimJob{SHA256: string(rune('a' + i)), Path: "p/x"}
	}
	if got := wt.tryClaimBatch(cands, "w1", time.Minute, maxClaimCount); len(got) != maxClaimCount {
		t.Fatalf("first claim: got %d, want %d", len(got), maxClaimCount)
	}
	if got := wt.claimLimit("w1"); got != 0 {
		t.Fatalf("fresh claimLimit = %d, want 0", got)
	}

	wt.mu.Lock()
	for sha, c := range wt.claims {
		c.at = time.Now().Add(-claimExpiry - time.Minute)
		wt.claims[sha] = c
	}
	wt.mu.Unlock()

	if got := wt.claimLimit("w1"); got != maxClaimCount {
		t.Fatalf("expired claimLimit = %d, want %d", got, maxClaimCount)
	}
	if got := wt.activeClaims("w1"); got != 0 {
		t.Fatalf("active claims after prune = %d, want 0", got)
	}
}

// backdateHeldNothing rewinds when the worker first reported holding nothing,
// so a test can cross abandonedClaimGrace without sleeping.
func backdateHeldNothing(t *testing.T, wt *workerTracker, name string, d time.Duration) {
	t.Helper()
	wt.mu.Lock()
	defer wt.mu.Unlock()
	ws, ok := wt.workers[name]
	if !ok {
		t.Fatalf("worker %q is not tracked", name)
	}
	if ws.HeldNothingSince.IsZero() {
		t.Fatalf("worker %q has no empty-report clock running", name)
	}
	ws.HeldNothingSince = time.Now().Add(-d)
}

// fullyClaimed leaves name holding a full batch it has returned no result for:
// the state a worker restart strands, where claimLimit is 0 and the worker
// cannot earn its way out.
func fullyClaimed(t *testing.T, name string) (*workerTracker, []hopper.ClaimJob) {
	t.Helper()
	wt := newWorkerTracker()
	cands := make([]hopper.ClaimJob, maxClaimCount)
	for i := range cands {
		cands[i] = hopper.ClaimJob{SHA256: string(rune('a' + i)), Path: "p/x"}
	}
	if got := wt.tryClaimBatch(cands, name, claimExpiry, maxClaimCount); len(got) != maxClaimCount {
		t.Fatalf("claim batch: got %d, want %d", len(got), maxClaimCount)
	}
	if got := wt.claimLimit(name); got != 0 {
		t.Fatalf("claimLimit while holding a full batch = %d, want 0", got)
	}
	return wt, cands
}

func TestWorkerTrackerHeartbeatReleasesAbandonedClaims(t *testing.T) {
	wt, cands := fullyClaimed(t, "grima")

	// The restarted worker reports an empty queue. The first such beat only
	// starts the clock: a beat assembled just before a fresh batch landed
	// looks exactly like this, and must not cost the worker its work.
	if _, abandoned := wt.heartbeat("grima", &workerHeartbeat{}); abandoned != 0 {
		t.Fatalf("first empty beat released %d claims, want 0", abandoned)
	}
	if got := wt.activeClaims("grima"); got != maxClaimCount {
		t.Fatalf("active claims after first empty beat = %d, want %d", got, maxClaimCount)
	}

	// Still inside the grace period: still untouched.
	backdateHeldNothing(t, wt, "grima", abandonedClaimGrace-time.Minute)
	if _, abandoned := wt.heartbeat("grima", &workerHeartbeat{}); abandoned != 0 {
		t.Fatalf("beat inside the grace period released %d claims, want 0", abandoned)
	}
	if got := wt.activeClaims("grima"); got != maxClaimCount {
		t.Fatalf("active claims inside the grace period = %d, want %d", got, maxClaimCount)
	}

	// Past it: the claims are dropped and the worker is servable again.
	backdateHeldNothing(t, wt, "grima", abandonedClaimGrace)
	if _, abandoned := wt.heartbeat("grima", &workerHeartbeat{}); abandoned != maxClaimCount {
		t.Fatalf("beat past the grace period released %d claims, want %d", abandoned, maxClaimCount)
	}
	if got := wt.claimLimit("grima"); got != maxClaimCount {
		t.Fatalf("claimLimit after release = %d, want %d", got, maxClaimCount)
	}
	// The samples are genuinely free again, not merely uncounted.
	if got := wt.tryClaimBatch(cands, "other", claimExpiry, 1); len(got) != 1 {
		t.Fatalf("released sample not reclaimable by another worker: %+v", got)
	}
}

func TestWorkerTrackerHeartbeatKeepsClaimsWorkerStillHolds(t *testing.T) {
	for _, tc := range []struct {
		name string
		beat workerHeartbeat
	}{
		// Slots busy: an in-progress scan, however long, keeps its claims. The
		// worker accounts for the whole batch (active + queue), which is what
		// makes them real rather than phantom.
		{"analysing", workerHeartbeat{active: 1, queue: maxClaimCount - 1}},
		// Nothing running yet, but a full prefetch buffer staged behind the
		// gate. These claims are real work the worker has not started.
		{"staged", workerHeartbeat{queue: maxClaimCount}},
		// Reporting more than hopper recorded is still not a discrepancy to act
		// on: the ledger is behind, not ahead.
		{"over-reported", workerHeartbeat{active: maxClaimCount + 5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wt, _ := fullyClaimed(t, "w1")

			// Start the clock, then report holding work: that must stop it.
			if _, abandoned := wt.heartbeat("w1", &workerHeartbeat{}); abandoned != 0 {
				t.Fatalf("first empty beat released %d claims, want 0", abandoned)
			}
			backdateHeldNothing(t, wt, "w1", 2*abandonedClaimGrace)
			beat := tc.beat
			if _, abandoned := wt.heartbeat("w1", &beat); abandoned != 0 {
				t.Fatalf("beat reporting held work released %d claims, want 0", abandoned)
			}

			// With the clock cleared, the next empty beat starts over rather
			// than inheriting the elapsed time from before.
			if _, abandoned := wt.heartbeat("w1", &workerHeartbeat{}); abandoned != 0 {
				t.Fatalf("beat after the clock reset released %d claims, want 0", abandoned)
			}
			if got := wt.activeClaims("w1"); got != maxClaimCount {
				t.Fatalf("active claims = %d, want %d", got, maxClaimCount)
			}
		})
	}
}

// A worker that accounts for only part of what hopper recorded has the rest
// trimmed, down to what it says it holds.
//
// Until 2026-09-08 only the both-zero case reconciled, so a partial drop never
// did: measured that day, hopper recorded 232 claims against nazgul-idle while
// the worker's own depth cap (1.1x its 96 slots) put its true holding near 106.
// Every consumer of ActiveClaims — the dashboard, claimLimit, dispatch
// decisions — was reading fiction, and the phantom claims pinned their samples
// away from other workers until the lease expired.
func TestWorkerTrackerHeartbeatTrimsPartiallyAccountedClaims(t *testing.T) {
	wt, _ := fullyClaimed(t, "w1")

	// The worker accounts for 4 of its 32 claims. One beat only starts the
	// clock: a just-handed batch is reported late, and must not be trimmed.
	held := workerHeartbeat{active: 1, queue: 3}
	if _, abandoned := wt.heartbeat("w1", &held); abandoned != 0 {
		t.Fatalf("first partial beat released %d claims, want 0 (grace not elapsed)", abandoned)
	}
	if got := wt.activeClaims("w1"); got != maxClaimCount {
		t.Fatalf("active claims after one beat = %d, want %d", got, maxClaimCount)
	}

	// Sustained past the grace, the unaccounted claims are released.
	backdateHeldNothing(t, wt, "w1", 2*abandonedClaimGrace)
	beat := held
	_, abandoned := wt.heartbeat("w1", &beat)
	if want := maxClaimCount - 4; abandoned != want {
		t.Fatalf("released %d claims, want %d", abandoned, want)
	}
	if got := wt.activeClaims("w1"); got != 4 {
		t.Fatalf("active claims = %d, want 4 (what the worker says it holds)", got)
	}
	// And it can claim again, which is the deadlock this prevents.
	if got := wt.claimLimit("w1"); got == 0 {
		t.Fatal("claimLimit still 0 after trimming phantom claims")
	}
}

func TestSizeClassBucketsByBounds(t *testing.T) {
	for _, tc := range []struct {
		bytes int64
		want  int
	}{
		{0, 0},
		{1<<20 - 1, 0},
		{1 << 20, 1},  // exactly 1 MiB → medium
		{32 << 20, 2}, // exactly 32 MiB → large
		{1 << 40, 2},
	} {
		if got := sizeClass(tc.bytes); got != tc.want {
			t.Errorf("sizeClass(%d) = %d, want %d", tc.bytes, got, tc.want)
		}
	}
}

func TestInterleaveBySizeClassSpreadsClassesEvenly(t *testing.T) {
	job := func(sha string, size int64) hopper.ClaimJob {
		return hopper.ClaimJob{SHA256: sha, Path: sha + ".bin", SizeBytes: size}
	}
	const big = 100 << 20

	// 4 smalls + 1 large: the large lands mid-stream (position 1/2 falls
	// between the smalls at 1/8, 3/8 and 5/8, 7/8), not at either end.
	got := interleaveBySizeClass([]hopper.ClaimJob{
		job("s1", 10), job("s2", 20), job("s3", 30), job("s4", 40), job("big", big),
	})
	want := []string{"s1", "s2", "big", "s3", "s4"}
	for i, w := range want {
		if got[i].SHA256 != w {
			t.Fatalf("position %d = %q, want %q (full: %v)", i, got[i].SHA256, w, shas(got))
		}
	}

	// An all-big run followed by all smalls must come back alternating-ish:
	// no batch prefix should be a solid block of one class.
	var cands []hopper.ClaimJob
	for i := range 4 {
		cands = append(cands, job("b"+strconv.Itoa(i), big))
	}
	for i := range 4 {
		cands = append(cands, job("t"+strconv.Itoa(i), 100))
	}
	mixed := interleaveBySizeClass(cands)
	for i := 0; i+1 < len(mixed); i += 2 {
		a, b := sizeClass(mixed[i].SizeBytes), sizeClass(mixed[i+1].SizeBytes)
		if a == b {
			t.Fatalf("positions %d,%d are both class %d (full: %v)", i, i+1, a, shas(mixed))
		}
	}

	// Stability: jobs within a class keep their input (tier) order.
	for i := 1; i < len(mixed); i++ {
		for j := range i {
			if sizeClass(mixed[j].SizeBytes) == sizeClass(mixed[i].SizeBytes) &&
				mixed[j].SHA256 > mixed[i].SHA256 {
				t.Fatalf("class-internal order not preserved: %q before %q", mixed[j].SHA256, mixed[i].SHA256)
			}
		}
	}

	// Short lists pass through untouched.
	two := []hopper.ClaimJob{job("x", big), job("y", 1)}
	if got := interleaveBySizeClass(two); got[0].SHA256 != "x" || got[1].SHA256 != "y" {
		t.Fatalf("short list reordered: %v", shas(got))
	}
}

func shas(jobs []hopper.ClaimJob) []string {
	out := make([]string, len(jobs))
	for i := range jobs {
		out[i] = jobs[i].SHA256
	}
	return out
}

func TestWorkerTrackerOldestPerWorkerPrunesStale(t *testing.T) {
	wt := newWorkerTracker()
	wt.claims["fresh"] = claim{worker: "w1", path: "fresh.bin", at: time.Now()}
	wt.claims["stale"] = claim{worker: "w1", path: "stale.bin", at: time.Now().Add(-time.Hour)}
	wt.workers["w1"] = &workerStats{ActiveClaims: 2}

	out := wt.oldestPerWorker(time.Minute)
	if len(out) != 1 || out["w1"].Path != "fresh.bin" {
		t.Fatalf("oldestPerWorker = %+v, want only fresh.bin for w1", out)
	}
	if _, stillThere := wt.claims["stale"]; stillThere {
		t.Fatal("stale claim was not pruned during oldestPerWorker walk")
	}
	if got := wt.activeClaims("w1"); got != 1 {
		t.Fatalf("active claims after stale prune = %d, want 1", got)
	}
}

func TestHandleHeartbeatRecordsTelemetryAndConvertsAges(t *testing.T) {
	api := &apiServer{tracker: newWorkerTracker()} // db nil: heartbeat must not touch it

	req := httptest.NewRequest(http.MethodGet,
		"/v1/work/heartbeat?worker=nuc&slots=4&active=2&queue=3&rss_mb=512&load1=1.50"+
			"&fps=2.500&errs=1&oldest_s=30&done_age_s=10&err_age_s=5&err=boom&version=9.9&traits=abcde",
		http.NoBody)
	req.RemoteAddr = "127.0.0.1:1234" // loopback keeps the bare worker name
	rec := httptest.NewRecorder()

	before := time.Now()
	api.handleHeartbeat(rec, req)
	after := time.Now()

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}

	ws := api.tracker.workers["nuc"]
	if ws == nil {
		t.Fatal("worker not recorded in tracker")
	}
	if ws.Slots != 4 || ws.ReportedActive != 2 || ws.Queue != 3 {
		t.Errorf("slots/active/queue = %d/%d/%d, want 4/2/3", ws.Slots, ws.ReportedActive, ws.Queue)
	}
	if ws.RSSMB != 512 || ws.Load1 != 1.5 || ws.FilesPerSec != 2.5 {
		t.Errorf("rss/load/fps = %d/%.2f/%.3f, want 512/1.50/2.500", ws.RSSMB, ws.Load1, ws.FilesPerSec)
	}
	if ws.ErrorsRecent != 1 || ws.LastError != "boom" {
		t.Errorf("errors = %d/%q, want 1/\"boom\"", ws.ErrorsRecent, ws.LastError)
	}
	if ws.Version != "9.9" || ws.Traits != "abcde" {
		t.Errorf("version/traits = %q/%q, want \"9.9\"/\"abcde\"", ws.Version, ws.Traits)
	}

	// Ages are converted to absolute times anchored at receipt; each must land
	// within the handler's execution window offset by the reported age.
	assertAge := func(label string, got time.Time, ageSec int) {
		t.Helper()
		lo := before.Add(-time.Duration(ageSec) * time.Second)
		hi := after.Add(-time.Duration(ageSec) * time.Second)
		if got.Before(lo) || got.After(hi) {
			t.Errorf("%s = %v, want within [%v, %v]", label, got, lo, hi)
		}
	}
	assertAge("OldestQueueSince", ws.OldestQueueSince, 30)
	assertAge("LastCompletion", ws.LastCompletion, 10)
	assertAge("LastErrorAt", ws.LastErrorAt, 5)
}

func TestHandleHeartbeatRejectsInvalidWorker(t *testing.T) {
	api := &apiServer{tracker: newWorkerTracker()}
	req := httptest.NewRequest(http.MethodGet, "/v1/work/heartbeat?worker=bad%20name", http.NoBody)
	rec := httptest.NewRecorder()
	api.handleHeartbeat(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	if len(api.tracker.workers) != 0 {
		t.Fatalf("invalid worker was recorded: %v", api.tracker.workers)
	}
}

func TestFilterCandidatesByWorkerToolsKeepsCompatibleJobsUnclaimed(t *testing.T) {
	tools := workerToolSet{"7z": true}
	cands := []hopper.ClaimJob{
		{SHA256: "elf", FileType: "elf"},
		{SHA256: "py", FileType: "python"},
		{SHA256: "cab", FileType: "cab"},
	}
	got := filterCandidatesByWorkerTools(cands, &tools)
	if len(got) != 2 || got[0].SHA256 != "py" || got[1].SHA256 != "cab" {
		t.Fatalf("filtered candidates = %+v, want python and cab only", got)
	}

	legacy := filterCandidatesByWorkerTools(cands, nil)
	if len(legacy) != 3 {
		t.Fatalf("legacy absent tool report filtered candidates: %+v", legacy)
	}
}

func TestFilterCandidatesBySize(t *testing.T) {
	cands := []hopper.ClaimJob{
		{SHA256: "small", SizeBytes: 1 << 20},        // 1 MiB
		{SHA256: "atcap", SizeBytes: 32 << 20},       // exactly 32 MiB
		{SHA256: "big", SizeBytes: (32 << 20) + 1},   // just over 32 MiB
		{SHA256: "huge", SizeBytes: 300 * (1 << 20)}, // 300 MiB
	}
	got := filterCandidatesBySize(cands, 32<<20)
	if len(got) != 2 || got[0].SHA256 != "small" || got[1].SHA256 != "atcap" {
		t.Fatalf("filtered candidates = %+v, want small and atcap only (<= 32 MiB)", got)
	}

	// maxBytes <= 0 means the worker advertised no cap: every candidate stays.
	for _, limit := range []int64{0, -1} {
		if uncapped := filterCandidatesBySize(cands, limit); len(uncapped) != len(cands) {
			t.Fatalf("cap %d filtered candidates: %+v", limit, uncapped)
		}
	}
}

func TestFilterCandidatesBySlots(t *testing.T) {
	cands := []hopper.ClaimJob{
		{SHA256: "pkg", SizeBytes: 300 * (1 << 20)}, // 300 MiB — ordinary
		{SHA256: "atcap", SizeBytes: 1 << 30},       // exactly 1 GiB
		{SHA256: "iso", SizeBytes: (1 << 30) + 1},   // just over 1 GiB — big archive
		{SHA256: "dvd", SizeBytes: 13 * (1 << 30)},  // 13 GiB DVD
	}

	// A small worker (< bigArchiveMinSlots) is offered no big archives.
	got := filterCandidatesBySlots(cands, bigArchiveMinSlots-1)
	if len(got) != 2 || got[0].SHA256 != "pkg" || got[1].SHA256 != "atcap" {
		t.Fatalf("small-worker filter = %+v, want pkg and atcap only (<= 1 GiB)", got)
	}

	// A worker advertising slots=1 (older builds' default) counts as small.
	if got := filterCandidatesBySlots(cands, 1); len(got) != 2 {
		t.Fatalf("slots=1 worker got %d candidates, want 2", len(got))
	}

	// A big worker (>= bigArchiveMinSlots) keeps every candidate.
	if got := filterCandidatesBySlots(cands, bigArchiveMinSlots); len(got) != len(cands) {
		t.Fatalf("big-worker filter dropped candidates: %+v", got)
	}
}

func TestTrimClientError(t *testing.T) {
	in := "cleave failed:\n\n   Failed to load traits\tfrom /usr/local/share/litmus/traits due to many validation errors while parsing the installed bundle"
	got := trimClientError(in)
	want := "cleave failed: Failed to load traits from /usr/local/share/litmus/traits due to many validation errors while parsing the"
	if got != want {
		t.Fatalf("trimClientError() = %q, want %q", got, want)
	}
	if utf8.RuneCountInString(got) > maxClientErrorRunes {
		t.Fatalf("trimClientError() returned %d runes, want <= %d", utf8.RuneCountInString(got), maxClientErrorRunes)
	}
}

func TestTrimClientErrorCountsRunes(t *testing.T) {
	in := strings.Repeat("•", maxClientErrorRunes+10)
	got := trimClientError(in)
	if utf8.RuneCountInString(got) != maxClientErrorRunes {
		t.Fatalf("trimClientError() returned %d runes, want %d", utf8.RuneCountInString(got), maxClientErrorRunes)
	}
	if !utf8.ValidString(got) {
		t.Fatal("trimClientError() returned invalid UTF-8")
	}
}

func TestResultBody(t *testing.T) {
	t.Parallel()

	want := []byte(`{"sha256":"abc","worker":"w","raw":{"fs":[]}}`)

	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	compressed := enc.EncodeAll(want, nil)
	if err := enc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cases := []struct {
		name     string
		encoding string
		body     []byte
		wantErr  bool
	}{
		{"identity_implicit", "", want, false},
		{"identity_explicit", "identity", want, false},
		{"zstd", "zstd", compressed, false},
		{"unsupported", "gzip", want, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodPost, "/v1/work/result", bytes.NewReader(tc.body))
			if tc.encoding != "" {
				r.Header.Set("Content-Encoding", tc.encoding)
			}
			rb, err := resultBody(r)
			if tc.wantErr {
				if err == nil {
					t.Fatal("resultBody: expected error for unsupported encoding, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("resultBody: %v", err)
			}
			defer rb.cleanup()
			got, err := io.ReadAll(rb.body)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("decoded body = %q, want %q", got, want)
			}
			if rb.overLimit() {
				t.Fatal("overLimit() = true for a body well under the limit")
			}
		})
	}
}

func TestUploadSampleFilenameFallback(t *testing.T) {
	t.Parallel()
	const sha = "60d11b7004c80ae17a900094bbddd0a92273167af2b15f7597b9749d1b5edaa2"

	// Real case (live audit 2026-08-08): a dependency uploaded with a
	// version-less PURL claim — the release is only in the filename.
	prov := &hopper.Sidecar{
		Package: hopper.PackageRef{Ecosystem: "javascript", Name: "pg", PURL: "pkg:npm/pg"},
	}
	s := uploadSample(sha, "pg-8.23.0.tgz", "incoming/uploads/pg-8.23.0.tgz", 1, prov)
	if s.Package != "pg" || s.Version != "8.23.0" {
		t.Errorf("versionless-PURL upload = (%q, %q), want (\"pg\", \"8.23.0\")", s.Package, s.Version)
	}
	if s.PURLBase != "pkg:npm/pg" {
		t.Errorf("PURLBase = %q, want \"pkg:npm/pg\"", s.PURLBase)
	}

	// Producer claims win: the parse must not override an explicit version.
	prov = &hopper.Sidecar{
		Package: hopper.PackageRef{Name: "pg", Version: "9.0.0-claimed", PURL: "pkg:npm/pg@9.0.0-claimed"},
	}
	s = uploadSample(sha, "pg-8.23.0.tgz", "incoming/uploads/pg-8.23.0.tgz", 1, prov)
	if s.Package != "pg" || s.Version != "9.0.0-claimed" {
		t.Errorf("claimed-version upload = (%q, %q), want (\"pg\", \"9.0.0-claimed\")", s.Package, s.Version)
	}

	// Real cases (live audit 2026-12-13): scan uploads claim only a versioned
	// PURL, and the filename drops the scope, so the joint parse took a
	// digit-bearing name's tail as part of the release ("500-0.51.0",
	// "v2-to-v3-0.3.0-rc.4"). The PURL's release wins over the filename.
	for _, tc := range []struct{ file, purl, want string }{
		{"svg-500-0.51.0.tgz", "pkg:npm/%40material-symbols/svg-500@0.51.0?checksum=sha1:315dc477", "0.51.0"},
		{"avi-session-format-v2-to-v3-0.3.0-rc.4.tgz", "pkg:npm/%40openkuke-ai/avi-session-format-v2-to-v3@0.3.0-rc.4", "0.3.0-rc.4"},
		{"http-2-1.3.2.gem", "pkg:gem/http-2@1.3.2?platform=ruby", "1.3.2"},
		{"rialo-s-loader-v4-program-0.5.0-alpha.0.crate", "pkg:cargo/rialo-s-loader-v4-program@0.5.0-alpha.0", "0.5.0-alpha.0"},
	} {
		s = uploadSample(sha, tc.file, "incoming/scan/pkg/x/"+tc.file, 1, &hopper.Sidecar{Package: hopper.PackageRef{PURL: tc.purl}})
		if s.Version != tc.want {
			t.Errorf("PURL-only upload %q = version %q, want %q", tc.file, s.Version, tc.want)
		}
	}

	// No provenance at all: identity comes from the filename alone, and an
	// unparseable filename stays empty rather than guessing.
	s = uploadSample(sha, "lodash-4.17.21.tgz", "incoming/uploads/lodash-4.17.21.tgz", 1, nil)
	if s.Package != "lodash" || s.Version != "4.17.21" {
		t.Errorf("bare upload = (%q, %q), want (\"lodash\", \"4.17.21\")", s.Package, s.Version)
	}
	s = uploadSample(sha, "evil.exe", "incoming/uploads/evil.exe", 1, nil)
	if s.Package != "" || s.Version != "" {
		t.Errorf("unparseable upload = (%q, %q), want empty", s.Package, s.Version)
	}
}

func TestSanitizeUploadFilename(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in, want string
	}{
		// Happy paths.
		{"sample.exe", "sample.exe"},
		{"My Document.zip", "My Document.zip"},
		{".gitignore", ".gitignore"},
		{"unicode-名前.tar.gz", "unicode-名前.tar.gz"}, //nolint:gosmopolitan // multilingual filename coverage is the point

		// Path traversal — sanitization MUST refuse these and the caller
		// substitutes a placeholder.
		{"..", ""},
		{".", ""},
		{"...", ""},
		{"../../etc/passwd", "passwd"},
		{"..\\..\\windows\\system32", "....windowssystem32"},
		{"/etc/passwd", "passwd"},
		{"\\", ""},
		{"/", ""},

		// NUL and non-whitespace control chars stripped; whitespace-like
		// control chars (CR/LF/tab) collapse to a single space so we don't
		// silently glue words.
		{"foo\x00bar", "foobar"},
		{"foo\rbar\nbaz", "foo bar baz"},
		{"\x01\x02\x03", ""},

		// Trailing dots/spaces (Windows ignores them; "evil.exe." → "evil.exe").
		{"evil.exe.", "evil.exe"},
		{"evil.exe   ", "evil.exe"},
		{"evil.exe. . .", "evil.exe"},

		// Reserved Windows names with and without extensions.
		{"CON", ""},
		{"con.txt", ""},
		{"LPT1.bin", ""},
		{"NUL", ""},
		{"console.txt", "console.txt"}, // not reserved — stem differs

		// Whitespace collapse.
		{"a   b\t\tc", "a b c"},

		// Empty-after-sanitize → empty result.
		{"   ", ""},
	}
	for _, tc := range cases {
		got := sanitizeUploadFilename(tc.in)
		if got != tc.want {
			t.Errorf("sanitizeUploadFilename(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSanitizeUploadFilenameTruncationIsUTF8Safe(t *testing.T) {
	t.Parallel()
	// 100 four-byte runes (400 bytes) followed by an extension — exceeds
	// uploadFilenameMax. Result must be well-formed UTF-8 and end in .bin.
	long := strings.Repeat("𝔸", 100) + ".bin"
	got := sanitizeUploadFilename(long)
	if got == "" {
		t.Fatalf("unexpectedly empty result for %d-byte input", len(long))
	}
	if !utf8.ValidString(got) {
		t.Fatalf("truncated filename is not valid UTF-8: %q", got)
	}
	if !strings.HasSuffix(got, ".bin") {
		t.Fatalf("truncated filename lost extension: %q", got)
	}
	if len(got) > uploadFilenameMax {
		t.Fatalf("len(got)=%d exceeds uploadFilenameMax=%d", len(got), uploadFilenameMax)
	}
}

func TestCheckBrowserCSRF(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		fetchSite   string
		contentType string
		wantOK      bool
	}{
		{"raw upload no headers", "", "", true},
		{"raw upload octet-stream", "same-origin", "application/octet-stream", true},
		{"cross-site blocked", "cross-site", "application/octet-stream", false},
		{"form-urlencoded blocked", "same-origin", "application/x-www-form-urlencoded", false},
		// Multipart carries the provenance envelope from forager and scan.
		// Same-origin multipart is allowed; a cross-site one is still blocked
		// by the Sec-Fetch-Site check above.
		{"multipart allowed (provenance upload)", "same-origin", "multipart/form-data; boundary=xyz", true},
		{"multipart cross-site blocked", "cross-site", "multipart/form-data; boundary=xyz", false},
		{"text/plain blocked (CORS simple)", "same-origin", "text/plain", false},
		{"json allowed", "same-origin", "application/json", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodPost, "/v1/intake/upload", http.NoBody)
			if tc.fetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}
			gotOK := checkBrowserCSRF(r) == nil
			if gotOK != tc.wantOK {
				t.Errorf("checkBrowserCSRF ok = %v, want %v", gotOK, tc.wantOK)
			}
		})
	}
}

func TestResolveDataPath(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	api := &apiServer{dataRoot: root}

	if abs, err := api.resolveDataPath("incoming/uploads/ab/cd/foo.bin"); err != nil {
		t.Errorf("normal path errored: %v (got %q)", err, abs)
	}
	for _, bad := range []string{
		"..",
		"../etc/passwd",
		"../../../../../../../etc/passwd",
	} {
		if _, err := api.resolveDataPath(bad); err == nil {
			t.Errorf("resolveDataPath(%q) should have failed", bad)
		}
	}
}

func TestSweepUploadTmp(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	tmp := filepath.Join(root, uploadDir, ".tmp")
	if err := os.MkdirAll(tmp, 0o750); err != nil {
		t.Fatal(err)
	}
	// Old orphan: should be removed.
	old := filepath.Join(tmp, "up-old")
	if err := os.WriteFile(old, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-2 * uploadTmpMaxAge)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	// Recent: should be kept.
	fresh := filepath.Join(tmp, "up-fresh")
	if err := os.WriteFile(fresh, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Non-upload file: should be untouched even if old.
	other := filepath.Join(tmp, "junk")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(other, past, past); err != nil {
		t.Fatal(err)
	}

	api := &apiServer{dataRoot: root}
	api.sweepUploadTmp()

	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("old orphan was not removed: err=%v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("fresh tmp file was removed: err=%v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("non-upload file was removed: err=%v", err)
	}
}

// Silences "imported and not used" complaints if a previous test gets
// trimmed; harmless when other tests reference io/os/filepath.
var _ = io.EOF

// multipartUpload encodes a provenance+file body. provFirst=false puts the file
// part before the provenance part to exercise the ordering guard.
func multipartUpload(t *testing.T, prov []byte, file []byte, provFirst bool) (body *bytes.Buffer, contentType string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	write := func(name string, data []byte) {
		p, err := mw.CreateFormField(name)
		if err != nil {
			t.Fatalf("create part %s: %v", name, err)
		}
		if _, err := p.Write(data); err != nil {
			t.Fatalf("write part %s: %v", name, err)
		}
	}
	if provFirst {
		write("provenance", prov)
		write("file", file)
	} else {
		write("file", file)
		write("provenance", prov)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}
	return &buf, mw.FormDataContentType()
}

func validProvenance(t *testing.T, file []byte, claimedSHA string) []byte {
	t.Helper()
	sc := hopper.Sidecar{
		SchemaVersion: hopper.SidecarSchemaVersion,
		Artifact:      hopper.Artifact{Filename: "evil-1.0.0.tgz", SHA256: claimedSHA, SizeBytes: int64(len(file))},
		Package:       hopper.PackageRef{Ecosystem: "npm", Name: "evil", Version: "1.0.0", Feed: "npm"},
		Fetch: hopper.Fetch{
			Collector: "forager+test", Category: "new", At: time.Now().UTC(),
			URL: "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz",
		},
	}
	b, err := json.Marshal(&sc)
	if err != nil {
		t.Fatalf("marshal provenance: %v", err)
	}
	return b
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func postUpload(t *testing.T, api *apiServer, body *bytes.Buffer, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/intake/upload", body)
	r.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	api.handleUpload(w, r)
	return w
}

// provenanceFrom builds an upload sidecar with an explicit collector and PURL,
// so a test can steer which tree the bytes land in.
func provenanceFrom(t *testing.T, file []byte, sha, collector, purl string) []byte {
	t.Helper()
	sc := hopper.Sidecar{
		SchemaVersion: hopper.SidecarSchemaVersion,
		Artifact:      hopper.Artifact{Filename: "evil-1.0.0.tgz", SHA256: sha, SizeBytes: int64(len(file))},
		Package:       hopper.PackageRef{PURL: purl},
		Fetch:         hopper.Fetch{Collector: collector, Category: "submitted", At: time.Now().UTC()},
	}
	b, err := json.Marshal(&sc)
	if err != nil {
		t.Fatalf("marshal provenance: %v", err)
	}
	return b
}

// uploadAPI is an upload server over a disposable verdict store.
func uploadAPI(t *testing.T) *apiServer {
	t.Helper()
	api, _, _ := verdictAPI(t)
	api.dataRoot = t.TempDir()
	return api
}

// mustUploadPath is where the store most recently saw sha.
func mustUploadPath(t *testing.T, api *apiServer, sha string) string {
	t.Helper()
	l, err := api.results.LabelOf(t.Context(), digestOf(sha))
	if err != nil || len(l.Paths) == 0 {
		t.Fatalf("LabelOf(%s) = %+v, %v", sha, l, err)
	}
	return l.Paths[0]
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestHandleUploadRepairsExistingPathWithWrongBytes(t *testing.T) {
	t.Parallel()
	api := uploadAPI(t)
	payload := []byte("the verified payload")
	sha := hexSHA256(payload)
	prov := provenanceFrom(t, payload, sha, "some-unlisted-tool", "")
	upload := func() *httptest.ResponseRecorder {
		body, ct := multipartUpload(t, prov, payload, true)
		return postUpload(t, api, body, ct)
	}
	if rec := upload(); rec.Code != http.StatusOK {
		t.Fatalf("first upload: %d %s", rec.Code, rec.Body.String())
	}
	original := mustUploadPath(t, api, sha)
	if err := os.Chmod(filepath.Join(api.dataRoot, original), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(api.dataRoot, original), []byte("corrupt replacement"), 0o444); err != nil {
		t.Fatal(err)
	}
	if rec := upload(); rec.Code != http.StatusOK {
		t.Fatalf("repair upload: %d %s", rec.Code, rec.Body.String())
	}
	repaired := mustUploadPath(t, api, sha)
	if repaired == original {
		t.Fatalf("canonical path remained on corrupted bytes: %q", repaired)
	}
	stored, err := os.ReadFile(filepath.Join(api.dataRoot, repaired))
	if err != nil {
		t.Fatal(err)
	}
	if got := hexSHA256(stored); got != sha {
		t.Fatalf("repaired path hashes to %s, want %s", got, sha)
	}
}

// TestHandleUploadCoordinateCollision covers the one place the coordinate tier
// can collide: two artifacts claiming a single PURL. Qualifiers are deliberately
// kept out of the path, so an Open VSX build and a Microsoft marketplace build of
// one extension share a directory — and must still keep their own bytes.
func TestHandleUploadCoordinateCollision(t *testing.T) {
	t.Parallel()
	api := uploadAPI(t)
	const purl = "pkg:vscode-extension/ms-python/python@2024.1.0"
	const wantDir = "incoming/scan/pkg/vscode-extension/ms-python/python/2024.1.0"
	payloads := [][]byte{[]byte("open vsx build"), []byte("marketplace build")}

	for _, payload := range payloads {
		prov := provenanceFrom(t, payload, hexSHA256(payload), "scan+build07", purl)
		body, ct := multipartUpload(t, prov, payload, true)
		if w := postUpload(t, api, body, ct); w.Code != http.StatusOK {
			t.Fatalf("upload: code=%d body=%s want 200", w.Code, w.Body.String())
		}
	}
	for _, payload := range payloads {
		sha := hexSHA256(payload)
		rel := mustUploadPath(t, api, sha)
		if dir := filepath.ToSlash(filepath.Dir(rel)); dir != wantDir {
			t.Errorf("Path = %q, want a file under %q", rel, wantDir)
		}
		stored, err := os.ReadFile(filepath.Join(api.dataRoot, rel))
		if err != nil {
			t.Fatalf("read stored sample %s: %v", rel, err)
		}
		if got := hexSHA256(stored); got != sha {
			t.Errorf("file at %s hashes to %s, but its row records %s", rel, got, sha)
		}
	}
}

// TestHandleUploadKeepsKnownBytesInPlace proves an upload of a digest hopper
// already holds refreshes the row without laying down a second copy — even when
// the new sidecar would route those bytes into an entirely different tree. It is
// what keeps a layout change, or a producer that skips the /v1/intake/held probe,
// from duplicating the corpus.
func TestHandleUploadKeepsKnownBytesInPlace(t *testing.T) {
	t.Parallel()
	api := uploadAPI(t)
	payload := []byte("submitted by a human, later identified as a package")
	sha := hexSHA256(payload)

	send := func(collector, purl string) {
		t.Helper()
		prov := provenanceFrom(t, payload, sha, collector, purl)
		body, ct := multipartUpload(t, prov, payload, true)
		if w := postUpload(t, api, body, ct); w.Code != http.StatusOK {
			t.Fatalf("upload: code=%d body=%s want 200", w.Code, w.Body.String())
		}
	}
	send("prism", "")
	first := mustUploadPath(t, api, sha)
	if want := "incoming/prism/sha/_unknown/"; !strings.HasPrefix(first, want) {
		t.Fatalf("Path = %q, want a digest-keyed path under %q", first, want)
	}

	// Same bytes, now carrying a coordinate that routes elsewhere.
	send("scan+build07", "pkg:npm/lodash@4.17.21")
	if got := mustUploadPath(t, api, sha); got != first {
		t.Errorf("known bytes moved from %q to %q", first, got)
	}
	if _, err := os.Stat(filepath.Join(api.dataRoot, "incoming", "scan")); !os.IsNotExist(err) {
		t.Errorf("a second copy was written under incoming/scan (stat err = %v)", err)
	}
}

// provenanceOnlyUpload builds a multipart body with just a "provenance" part and
// no "file" part — the refresh shape scan sends for a dependency hopper already
// holds the bytes for.
func provenanceOnlyUpload(t *testing.T, prov []byte) (body *bytes.Buffer, contentType string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	p, err := mw.CreateFormField("provenance")
	if err != nil {
		t.Fatalf("create provenance part: %v", err)
	}
	if _, err := p.Write(prov); err != nil {
		t.Fatalf("write provenance: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}
	return &buf, mw.FormDataContentType()
}

func TestHandleKnownBatchCap(t *testing.T) {
	t.Parallel()
	api := uploadAPI(t)
	shas := make([]string, maxKnownBatch+1)
	for i := range shas {
		shas[i] = strings.Repeat("a", 64)
	}
	reqBody := mustJSON(t, knownRequest{SHA256: shas})
	r := httptest.NewRequest(http.MethodPost, "/v1/intake/held", bytes.NewReader(reqBody))
	w := httptest.NewRecorder()
	api.handleKnown(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("code=%d want 413 for oversized batch", w.Code)
	}
}

func TestHandleUploadMultipartRejections(t *testing.T) {
	t.Parallel()
	file := []byte("some bytes")
	sum := sha256.Sum256(file)
	sha := hex.EncodeToString(sum[:])

	t.Run("sha mismatch", func(t *testing.T) {
		t.Parallel()
		api := uploadAPI(t)
		wrong := strings.Repeat("0", 64)
		body, ct := multipartUpload(t, validProvenance(t, file, wrong), file, true)
		if w := postUpload(t, api, body, ct); w.Code != http.StatusBadRequest {
			t.Errorf("code=%d body=%s want 400", w.Code, w.Body.String())
		}
	})

	t.Run("file before provenance", func(t *testing.T) {
		t.Parallel()
		api := uploadAPI(t)
		body, ct := multipartUpload(t, validProvenance(t, file, sha), file, false)
		if w := postUpload(t, api, body, ct); w.Code != http.StatusBadRequest {
			t.Errorf("code=%d body=%s want 400", w.Code, w.Body.String())
		}
	})

	t.Run("invalid provenance json", func(t *testing.T) {
		t.Parallel()
		api := uploadAPI(t)
		body, ct := multipartUpload(t, []byte("{not json"), file, true)
		if w := postUpload(t, api, body, ct); w.Code != http.StatusBadRequest {
			t.Errorf("code=%d body=%s want 400", w.Code, w.Body.String())
		}
	})

	t.Run("provenance too large", func(t *testing.T) {
		t.Parallel()
		api := uploadAPI(t)
		// A provenance part past the transport cap must be rejected as oversized,
		// not truncated into unparseable JSON and misreported as invalid. Pad
		// well-formed JSON past uploadProvenanceMaxBytes; the read never parses it.
		oversized := append([]byte(`{"pad":"`), bytes.Repeat([]byte("a"), uploadProvenanceMaxBytes+1)...)
		oversized = append(oversized, []byte(`"}`)...)
		body, ct := multipartUpload(t, oversized, file, true)
		w := postUpload(t, api, body, ct)
		if w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("code=%d body=%s want 413", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"code":"provenance_too_large"`) {
			t.Errorf("body=%s want code provenance_too_large", w.Body.String())
		}
	})

	t.Run("missing required field", func(t *testing.T) {
		t.Parallel()
		api := uploadAPI(t)
		// Valid JSON, valid sha, but no collector — Validate must reject.
		sc := hopper.Sidecar{
			SchemaVersion: hopper.SidecarSchemaVersion,
			Artifact:      hopper.Artifact{Filename: "x.tgz", SHA256: sha},
			Fetch:         hopper.Fetch{Category: "new", At: time.Now().UTC()},
		}
		prov := mustJSON(t, &sc)
		body, ct := multipartUpload(t, prov, file, true)
		if w := postUpload(t, api, body, ct); w.Code != http.StatusBadRequest {
			t.Errorf("code=%d body=%s want 400", w.Code, w.Body.String())
		}
	})
}

// TestClassifyResultError pins which worker-reported errors are permanent
// (marked skip, never re-queued) versus transient (re-queued). The deterministic
// analysis-guard trips must be permanent; the load-shedding errors must not be,
// since they succeed once the worker pool drains.
func TestClassifyResultError(t *testing.T) {
	tests := []struct {
		name     string
		errMsg   string
		wantSkip string
		wantPerm bool
	}{
		{"file count guard", "cleave analysis of x.zip: Exceeded maximum file count (100000)", "oversized", true},
		{"extraction size guard", "cleave analysis of x.zip: Exceeded maximum total extraction size", "oversized", true},
		{"archive depth guard", "cleave analysis of x.zip: Maximum archive depth (8) exceeded", "oversized", true},
		{"decode depth guard", "cleave analysis of x.gz: Maximum decode depth 8 exceeded", "oversized", true},
		{"file count limit", "file count limit exceeded", "oversized", true},
		{"zip bomb", "Archive has suspicious compression ratio (potential zip bomb)", "oversized", true},
		{"worker size cap", "file size 17179869185 exceeds per-job cap of 17179869184 bytes", "oversized", true},
		{"legacy prefetch cap", "file size 1359668904 exceeds per-job prefetch cap of 536870912 bytes", "oversized", true},
		{"corrupt gzip", "cleave analysis of x.tar.gz: Failed to read tar entry: invalid gzip header", "corrupt", true},
		{"missing", "Path does not exist", "missing", true},
		// Load-shedding must stay retryable: the same input succeeds once capacity frees up.
		{"too many active tasks", "Rejecting request: too many active analysis tasks", "", false},
		{"server overloaded", "Server overloaded (too many active analyses)", "", false},
		{"unknown transient", "connection reset by peer", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			skip, perm := classifyResultError(tc.errMsg)
			if perm != tc.wantPerm || skip != tc.wantSkip {
				t.Errorf("classifyResultError(%q) = (%q, %v), want (%q, %v)",
					tc.errMsg, skip, perm, tc.wantSkip, tc.wantPerm)
			}
		})
	}
}

// TestAcquireSlot pins the shed-fast contract: a free slot is taken instantly, a
// saturated pool sheds with errSaturated within the bound (not blocking until
// the client times out), and a cancelled context returns its own error so the
// caller can tell "client gave up" from "server saturated".
func TestAcquireSlot(t *testing.T) {
	t.Run("free slot acquires immediately", func(t *testing.T) {
		sem := make(chan struct{}, 1)
		if err := acquireSlotWithin(context.Background(), sem, time.Second); err != nil {
			t.Fatalf("acquire on free pool: %v", err)
		}
	})

	t.Run("nil pool is unlimited", func(t *testing.T) {
		if err := acquireSlotWithin(context.Background(), nil, time.Second); err != nil {
			t.Fatalf("acquire on nil pool: %v", err)
		}
	})

	t.Run("saturated pool sheds within the bound", func(t *testing.T) {
		sem := make(chan struct{}, 1)
		sem <- struct{}{} // pool full
		start := time.Now()
		err := acquireSlotWithin(context.Background(), sem, 20*time.Millisecond)
		elapsed := time.Since(start)
		if !errors.Is(err, errSaturated) {
			t.Fatalf("saturated acquire = %v, want errSaturated", err)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("shed took %v, expected to bail near the 20ms bound", elapsed)
		}
	})

	t.Run("freed slot is taken before the bound", func(t *testing.T) {
		sem := make(chan struct{}, 1)
		sem <- struct{}{}
		go func() {
			time.Sleep(10 * time.Millisecond)
			<-sem // free it
		}()
		if err := acquireSlotWithin(context.Background(), sem, time.Second); err != nil {
			t.Fatalf("acquire after slot freed: %v", err)
		}
	})

	t.Run("cancelled context returns ctx error, not errSaturated", func(t *testing.T) {
		sem := make(chan struct{}, 1)
		sem <- struct{}{} // pool full
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := acquireSlotWithin(ctx, sem, time.Second)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled acquire = %v, want context.Canceled", err)
		}
	})
}

// TestUploadSampleWheelIdentity is the sckit-worm upload (2026-09-23): a bare
// memoryos-2.0.34-py3-none-any.whl with no sidecar. Before the fix it was
// stored as package "memoryos", version "2.0.34-py3-none-any", purl_base "" —
// invisible to the pinned-sighting queue, whose join is purl_base+version.
func TestUploadSampleWheelIdentity(t *testing.T) {
	t.Parallel()
	const sha = "60d11b7004c80ae17a900094bbddd0a92273167af2b15f7597b9749d1b5edaa2"
	for _, tc := range []struct {
		file, wantPURL, wantVersion string
	}{
		{"memoryos-2.0.34-py3-none-any.whl", "pkg:pypi/memoryos", "2.0.34"},
		// Build tag: part of the file's name, not of the release.
		{"memoryos-2.0.34-1-py3-none-any.whl", "pkg:pypi/memoryos", "2.0.34"},
		// PEP 503 fold of the escaped distribution name.
		{"Memory_OS-2.0.34-cp312-cp312-manylinux_2_17_x86_64.whl", "pkg:pypi/memory-os", "2.0.34"},
	} {
		s := uploadSample(sha, tc.file, "incoming/uploads/_unknown/"+tc.file, 1, nil)
		if s.PURLBase != tc.wantPURL || s.Version != tc.wantVersion {
			t.Errorf("uploadSample(%q) = (purl %q, version %q), want (%q, %q)",
				tc.file, s.PURLBase, s.Version, tc.wantPURL, tc.wantVersion)
		}
		if s.Ecosystem != "python" {
			t.Errorf("uploadSample(%q) ecosystem = %q, want python", tc.file, s.Ecosystem)
		}
	}

	// A producer's own identity wins; the wheel only fills gaps.
	prov := &hopper.Sidecar{Package: hopper.PackageRef{
		Ecosystem: "pypi", Name: "memoryos", Version: "2.0.34", PURL: "pkg:pypi/MemoryOS@2.0.34",
	}}
	s := uploadSample(sha, "memoryos-2.0.34-py3-none-any.whl", "incoming/uploads/x.whl", 1, prov)
	if s.PURLBase != "pkg:pypi/memoryos" || s.Version != "2.0.34" {
		t.Errorf("sidecar wheel upload = (%q, %q)", s.PURLBase, s.Version)
	}

	// An sdist is not inferred: .tar.gz names no registry.
	s = uploadSample(sha, "memoryos-2.0.34.tar.gz", "incoming/uploads/_unknown/memoryos-2.0.34.tar.gz", 1, nil)
	if s.PURLBase != "" || s.Version != "2.0.34" {
		t.Errorf("sdist upload = (purl %q, version %q), want (\"\", \"2.0.34\")", s.PURLBase, s.Version)
	}
}

func TestHandleResultRejectsRootSHAMismatch(t *testing.T) {
	ctx := context.Background()
	db := newCatalog(t)
	claimed := strings.Repeat("a", 64)
	reported := strings.Repeat("b", 64)
	if err := db.InsertSample(ctx, &hopper.Sample{SHA256: claimed, Path: "pending/sample.bin", Label: "unknown"}); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(resultRequest{
		SHA256: claimed,
		Worker: "worker1",
		Raw:    json.RawMessage(`{"fs":[{"sha":"` + reported + `","type":"elf","dp":0}]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	api := &apiServer{results: db.st, tracker: newWorkerTracker(), progress: &loadProgress{}}
	rec := httptest.NewRecorder()
	api.handleResult(rec, httptest.NewRequest(http.MethodPost, "/v1/work/result", bytes.NewReader(body)))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if n := db.verdicts(claimed); n != 0 {
		t.Fatalf("mismatched result was stored: %d verdicts", n)
	}
}

// TestHandleResultShedsLoadWhenSaturated verifies that with no ingestion slot
// free the handler sheds load with 503 + Retry-After instead of reading and
// buffering the body. A pre-filled cap-1 resultSem plus a cancelled request
// context makes acquireResult take the ctx.Done path deterministically.
func TestHandleResultShedsLoadWhenSaturated(t *testing.T) {
	ctx := context.Background()
	db := newCatalog(t)

	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := db.InsertSample(ctx, &hopper.Sample{
		SHA256: sha, Source: "test", Path: "bad/x.bin", Label: "bad", LabelSource: "test",
	}); err != nil {
		t.Fatalf("InsertSample: %v", err)
	}

	api := &apiServer{
		results: db.st, tracker: newWorkerTracker(), progress: &loadProgress{},
		resultSem: make(chan struct{}, 1),
	}
	api.resultSem <- struct{}{} // occupy the only slot

	body, err := json.Marshal(resultRequest{SHA256: sha, Worker: "w", Raw: json.RawMessage(`{"fs":[]}`)})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	reqCtx, cancel := context.WithCancel(ctx)
	cancel()
	req := httptest.NewRequest(http.MethodPost, "/v1/work/result", bytes.NewReader(body)).WithContext(reqCtx)
	rec := httptest.NewRecorder()

	api.handleResult(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("expected Retry-After header on shed response")
	}
	if n := db.verdicts(sha); n != 0 {
		t.Errorf("result was stored despite load shedding: %d verdicts", n)
	}
}

func TestHandleResultStoresAfterRequestContextCanceled(t *testing.T) {
	ctx := context.Background()
	db := newCatalog(t)

	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := db.InsertSample(ctx, &hopper.Sample{
		SHA256:      sha,
		Source:      "test",
		Path:        "bad/sample.bin",
		Label:       "bad",
		LabelSource: "test",
	}); err != nil {
		t.Fatalf("InsertSample: %v", err)
	}

	raw := json.RawMessage(`{"fs":[{"sha":"` + sha + `","type":"elf","dp":0}]}`)
	body, err := json.Marshal(resultRequest{
		SHA256: sha,
		Worker: "worker1",
		Raw:    raw,
		ML:     json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	reqCtx, cancelReq := context.WithCancel(ctx)
	cancelReq()
	req := httptest.NewRequest(http.MethodPost, "/v1/work/result", bytes.NewReader(body)).WithContext(reqCtx)
	rec := httptest.NewRecorder()
	api := &apiServer{results: db.st, tracker: newWorkerTracker(), progress: &loadProgress{}}

	api.handleResult(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	if n := db.verdicts(sha); n == 0 {
		t.Fatal("result was not stored")
	}
}
