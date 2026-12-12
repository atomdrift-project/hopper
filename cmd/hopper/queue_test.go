package main

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"testing"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// queueFiles queues n files on disk at priority p, named prefix0 to
// prefix(n-1) in the order hopper saw them, and queued in that order.
func queueFiles(t *testing.T, pool *pgxpool.Pool, p store.Priority, prefix string, n int) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), `WITH s AS (
			INSERT INTO samples (sha256, size_bytes, file_type)
			SELECT sha256(convert_to($1 || i, 'UTF8')), 900, 'npm' FROM generate_series(0, $2 - 1) i
			ORDER BY i RETURNING id),
		l AS (INSERT INTO locations (path, sample_id) SELECT 'pool/' || id, id FROM s)
		INSERT INTO queue (sample_id, priority, queued_at)
		SELECT id, $3, now() - make_interval(secs => 1000000 - id) FROM s`, prefix, n, int16(p)); err != nil {
		t.Fatal(err)
	}
}

// tiers returns the names of the files handed out, by tier, in the order
// they were handed out, and fails the test on a file handed out twice.
func tiers(t *testing.T, jobs []hopper.ClaimJob, names map[string]string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	seen := map[string]bool{}
	for _, j := range jobs {
		if seen[j.SHA256] {
			t.Errorf("%s handed out twice in one batch", names[j.SHA256])
		}
		seen[j.SHA256] = true
		out[j.Tier] = append(out[j.Tier], names[j.SHA256])
	}
	return out
}

// queuedNames maps the digests queueFiles made back to their names.
func queuedNames(prefix string, n int) map[string]string {
	out := make(map[string]string, n)
	for i := range n {
		name := fmt.Sprintf("%s%d", prefix, i)
		out[hexSum([]byte(name))] = name
	}
	return out
}

// handOut claims count jobs for a worker with 8 slots.
func handOut(t *testing.T, api *apiServer, count int, llm bool) []hopper.ClaimJob {
	t.Helper()
	jobs, err := api.claimJobs(t.Context(), "w1", count, nil, 0, 8, llm)
	if err != nil {
		t.Fatal(err)
	}
	return jobs
}

// The unanalyzed backlog is served from both ends, half each, no file twice;
// first scans of compromised packages take at most their share, newest first.
func TestQueueLadderShares(t *testing.T) {
	api, _, pool := verdictAPI(t)
	queueFiles(t, pool, store.QueueCompromised, "c", 20)
	queueFiles(t, pool, store.QueueNew, "n", 20)
	names := queuedNames("c", 20)
	maps.Copy(names, queuedNames("n", 20))
	got := tiers(t, handOut(t, api, 8, true), names)
	want := map[string][]string{
		tierCompromised:      {"c19", "c18"}, // 8 × compromisedShare
		tierUnanalyzedNewest: {"n19", "n18", "n17"},
		tierUnanalyzed:       {"n0", "n1", "n2"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("batch %v, want %v", got, want)
	}
}

// With fewer files than the batch, the two ends meet and hand out each file
// once.
func TestQueueLadderBothEndsMeet(t *testing.T) {
	api, _, pool := verdictAPI(t)
	queueFiles(t, pool, store.QueueNew, "n", 3)
	jobs := handOut(t, api, 8, true)
	got := tiers(t, jobs, queuedNames("n", 3))
	if len(jobs) != 3 || fmt.Sprint(got) != fmt.Sprint(map[string][]string{tierUnanalyzedNewest: {"n2", "n1", "n0"}}) {
		t.Errorf("batch %v, want all three from the newest end", got)
	}
}

// Files to describe go only to a worker that has not said it lacks an LLM,
// and at most their share of the batch.
func TestQueueLadderDescribeGate(t *testing.T) {
	api, _, pool := verdictAPI(t)
	queueFiles(t, pool, store.QueueDescribe, "d", 20)
	queueFiles(t, pool, store.QueueNew, "n", 20)
	names := queuedNames("d", 20)
	maps.Copy(names, queuedNames("n", 20))
	if got := tiers(t, handOut(t, api, 10, false), names); len(got[tierMissingLLM]) != 0 {
		t.Errorf("a worker without an LLM was handed files to describe: %v", got)
	}
	if got := tiers(t, handOut(t, api, 10, true), names); len(got[tierMissingLLM]) != 1 { // 10 × describeShare
		t.Errorf("batch %v, want one file to describe", got)
	}

	for form, want := range map[string]bool{"": true, "llm=1": true, "llm=0": false} {
		q, err := url.ParseQuery(form)
		if err != nil {
			t.Fatal(err)
		}
		if got := parseNextParams(q).llm; got != want {
			t.Errorf("parseNextParams(%q).llm = %v, want %v", form, got, want)
		}
	}
}

// Repairs and rescans by age take their shares of a batch ahead of first
// scans, each a tenth of what is left when the ladder reaches it, oldest
// queued first.
func TestQueueLadderRepairRescanShares(t *testing.T) {
	api, _, pool := verdictAPI(t)
	queueFiles(t, pool, store.QueueRepair, "r", 30)
	queueFiles(t, pool, store.QueueStale, "s", 30)
	queueFiles(t, pool, store.QueueNew, "n", 200)
	names := queuedNames("r", 30)
	maps.Copy(names, queuedNames("s", 30))
	maps.Copy(names, queuedNames("n", 200))
	got := tiers(t, handOut(t, api, 200, true), names)
	want := map[string]int{tierRepair: 20, tierRescanAge: 18, tierUnanalyzedNewest: 81, tierUnanalyzed: 81}
	for tier, n := range want {
		if len(got[tier]) != n {
			t.Errorf("%s handed out %d, want %d", tier, len(got[tier]), n)
		}
	}
	if len(got) != len(want) {
		t.Errorf("tiers %v, want only %v", slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
	}
	if r, s := got[tierRepair], got[tierRescanAge]; len(r) > 0 && len(s) > 0 && (r[0] != "r0" || s[0] != "s0") {
		t.Errorf("repairs from %s, rescans from %s: want the oldest queued first", r[0], s[0])
	}
}

// With no first scans left, what the shares leave goes to repairs and then
// rescans by age at the foot of the ladder: no worker idles while either is
// owed.
func TestQueueLadderIdleRepairRescan(t *testing.T) {
	api, _, pool := verdictAPI(t)
	queueFiles(t, pool, store.QueueRepair, "r", 20)
	queueFiles(t, pool, store.QueueStale, "s", 20)
	names := queuedNames("r", 20)
	maps.Copy(names, queuedNames("s", 20))
	got := tiers(t, handOut(t, api, 100, true), names)
	want := map[string]int{tierRepair: 10, tierRescanAge: 9, tierRepairIdle: 10, tierRescanIdle: 11}
	for tier, n := range want {
		if len(got[tier]) != n {
			t.Errorf("%s handed out %d, want %d", tier, len(got[tier]), n)
		}
	}
	if len(got) != len(want) {
		t.Errorf("tiers %v, want only %v", slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
	}
}

// TestClaimTierOrderMatchesLadder keeps the dashboard's tier list in step with
// the ladder a worker able to take every tier is actually offered.
func TestClaimTierOrderMatchesLadder(t *testing.T) {
	s := &apiServer{results: &store.Store{}}
	var ladder []string
	for _, tier := range s.queueLadder(bigArchiveMinSlots, 0, nil, true) {
		ladder = append(ladder, tier.name)
	}
	if got := claimTierOrder(); !slices.Equal(got, ladder) {
		t.Errorf("claimTierOrder() = %q\nqueueLadder         = %q", got, ladder)
	}
}
