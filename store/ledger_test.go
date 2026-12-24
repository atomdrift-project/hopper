package store

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestAcquisitionSubject(t *testing.T) {
	digest := sum("bytes")
	for _, tc := range []struct{ target, want string }{
		{"sha256:" + digest, digest},
		{"sha256:" + "ABCDEF" + digest[6:], "abcdef" + digest[6:]},
		{"pkg:npm/evil@1.0.0", "pkg:npm/evil"},
		{"pkg:npm/%40scope/evil@1.0.0", "pkg:npm/%40scope/evil"},
		{"pkg:npm/evil@*", "pkg:npm/evil"},
		{"pkg:github/owner/repo@HEAD", "pkg:github/owner/repo"},
		{"pkg:oci/app?repository_url=ghcr.io%2Fowner&tag=%2A", "pkg:oci/app?repository_url=ghcr.io%2Fowner"},
		{"pkg:oci/app@sha256:" + digest + "?repository_url=ghcr.io%2Fowner", "pkg:oci/app?repository_url=ghcr.io%2Fowner"},
		{"pkg:vscode-extension/pub.ext#review-current", "pkg:vscode-extension/pub.ext"},
		{"https://example.test/evil.tgz", ""},
		{"", ""},
	} {
		if got := acquisitionSubject(tc.target); got != tc.want {
			t.Errorf("acquisitionSubject(%q) = %q, want %q", tc.target, got, tc.want)
		}
	}
}

// A reopened target is offered to acquirers again even when the claims it
// came from were already stamped attempted, which is the usual case: a pass
// that died holding the claim leaves the next pass to stamp them as taken.
func TestReopenAcquisitionsRequeuesSightings(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	digest := sum("acquired bytes")
	claims := []Sighting{
		{Source: "osv", Subject: "pkg:npm/evil", Affected: "1.0.0", Claim: "malicious"},
		{Source: "socket", Subject: "pkg:npm/evil", Affected: "1.0.0", Claim: "suspicious"},
		{Source: "ghsa", Subject: "pkg:npm/evil", Affected: "1.0.0", Claim: "vulnerable"},
		{Source: "osv", Subject: "pkg:npm/other", Affected: "2.0.0", Claim: "malicious"},
		{Source: "bazaar", Subject: digest, Claim: "malicious"},
	}
	if _, err := st.AddSightings(ctx, claims); err != nil {
		t.Fatal(err)
	}
	const (
		lost   = "pkg:npm/evil@1.0.0"  // claimed by a pass that died
		failed = "pkg:npm/other@2.0.0" // claimed, fetch failed
		held   = "sha256:"             // acquired; digest appended below
	)
	for _, target := range []string{lost, failed, held + digest, "https://example.test/evil.tgz"} {
		if ok, err := st.ClaimAcquisition(ctx, target, time.Hour); err != nil || !ok {
			t.Fatalf("ClaimAcquisition(%q) = %v, %v", target, ok, err)
		}
	}
	if _, err := st.FinishAcquisition(ctx, failed, false, time.Hour, "404"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FinishAcquisition(ctx, held+digest, true, 0, ""); err != nil {
		t.Fatal(err)
	}
	keys := make([]SightingKey, len(claims))
	for i, c := range claims {
		keys[i] = SightingKey{Source: c.Source, Subject: c.Subject, Affected: c.Affected}
	}
	if n, err := st.MarkAttempted(ctx, keys); err != nil || n != int64(len(claims)) {
		t.Fatalf("MarkAttempted = %d, %v; want %d", n, err, len(claims))
	}

	unattempted := func() map[string]bool {
		t.Helper()
		rows, err := st.pool.Query(ctx, `SELECT source || ' ' || subject FROM sightings WHERE attempted_at IS NULL`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]bool{}
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				t.Fatal(err)
			}
			out[k] = true
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}

	want := Reopened{Targets: 2, Sightings: 2, Unmapped: 1} // lost and the URL; osv and socket's evil
	preview, err := st.ReopenAcquisitions(ctx, nil, true, true)
	if err != nil || preview != want {
		t.Fatalf("dry run = %+v, %v; want %+v", preview, err, want)
	}
	if got := unattempted(); len(got) != 0 {
		t.Fatalf("dry run unstamped %v", got)
	}

	got, err := st.ReopenAcquisitions(ctx, nil, true, false)
	if err != nil || got != want {
		t.Fatalf("ReopenAcquisitions(unfinished) = %+v, %v; want %+v", got, err, want)
	}
	if u := unattempted(); len(u) != 2 || !u["osv pkg:npm/evil"] || !u["socket pkg:npm/evil"] {
		t.Errorf("offered again: %v; want osv's and socket's pkg:npm/evil, not the vulnerability or other subjects", u)
	}
	if ok, err := st.ClaimAcquisition(ctx, lost, time.Hour); err != nil || !ok {
		t.Errorf("reclaim %s = %v, %v; want claimed", lost, ok, err)
	}
	if ok, err := st.ClaimAcquisition(ctx, failed, time.Hour); err != nil || ok {
		t.Errorf("claim %s = %v, %v; an unfinished-only reopen left it claimed", failed, ok, err)
	}

	// Naming a target reopens it alone, finished or not, but never one acquired.
	got, err = st.ReopenAcquisitions(ctx, []string{failed, held + digest}, false, false)
	if err != nil || got != (Reopened{Targets: 1, Sightings: 1}) {
		t.Fatalf("ReopenAcquisitions(named) = %+v, %v; want the failed target and its claim", got, err)
	}
	if u := unattempted(); !u["osv pkg:npm/other"] || u["bazaar "+digest] {
		t.Errorf("offered again: %v; want osv's pkg:npm/other and not the acquired digest", u)
	}
	if ok, err := st.ClaimAcquisition(ctx, held+digest, time.Hour); err != nil || ok {
		t.Errorf("claim acquired %s = %v, %v; want refused", held+digest, ok, err)
	}
}

// A claimant gives back only a claim it never finished. A finished or acquired
// target is another pass's completed work and stays claimed.
func TestReleaseAcquisition(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	const (
		cut      = "pkg:npm/cut@1.0.0"    // claimed, pass shut down mid-fetch
		failed   = "pkg:npm/failed@1.0.0" // claimed, fetch failed
		acquired = "pkg:npm/held@1.0.0"   // claimed, fetched
		marked   = "pkg:npm/marked@1.0.0" // acquired with no finish time, as no writer leaves it
	)
	for _, target := range []string{cut, failed, acquired, marked} {
		if ok, err := st.ClaimAcquisition(ctx, target, time.Hour); err != nil || !ok {
			t.Fatalf("ClaimAcquisition(%q) = %v, %v", target, ok, err)
		}
	}
	if _, err := st.FinishAcquisition(ctx, failed, false, time.Hour, "404"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FinishAcquisition(ctx, acquired, true, 0, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE sighting_acquisitions SET acquired = true WHERE target = $1`, marked); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		target string
		want   bool
	}{
		{cut, true},
		{cut, false}, // released already
		{failed, false},
		{acquired, false},
		{marked, false},
		{"pkg:npm/never-claimed@1.0.0", false},
	} {
		if got, err := st.ReleaseAcquisition(ctx, tc.target); err != nil || got != tc.want {
			t.Errorf("ReleaseAcquisition(%q) = %v, %v; want %v", tc.target, got, err, tc.want)
		}
	}
	if ok, err := st.ClaimAcquisition(ctx, cut, time.Hour); err != nil || !ok {
		t.Errorf("reclaim released %s = %v, %v; want claimed", cut, ok, err)
	}
	for _, target := range []string{failed, acquired, marked} {
		if ok, err := st.ClaimAcquisition(ctx, target, time.Hour); err != nil || ok {
			t.Errorf("claim %s = %v, %v; want still held", target, ok, err)
		}
	}
}

// A failed fetch is tried again by itself, once per offer and a bounded number
// of times; an answer ("gone", "unwanted"), an old backlog and an acquired
// target are not.
func TestReofferAcquisitions(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	const (
		failed   = "pkg:github/evil/kit@HEAD"
		lost     = "pkg:npm/lost@1.0.0"
		gone     = "pkg:npm/gone@1.0.0"
		old      = "pkg:npm/old@1.0.0"
		acquired = "pkg:npm/held@1.0.0"
		waiting  = "pkg:npm/waiting@1.0.0"
	)
	var claims []Sighting
	var keys []SightingKey
	for _, target := range []string{failed, lost, gone, old, acquired, waiting} {
		if ok, err := st.ClaimAcquisition(ctx, target, 30*time.Minute); err != nil || !ok {
			t.Fatalf("ClaimAcquisition(%q) = %v, %v", target, ok, err)
		}
		c := Sighting{Source: "osm", Subject: acquisitionSubject(target), Claim: "malicious"}
		claims = append(claims, c)
		keys = append(keys, SightingKey{Source: c.Source, Subject: c.Subject})
	}
	if _, err := st.AddSightings(ctx, claims); err != nil {
		t.Fatal(err)
	}
	if _, err := st.MarkAttempted(ctx, keys); err != nil {
		t.Fatal(err)
	}
	finish := func(target string, ok bool, retry time.Duration) {
		t.Helper()
		if done, err := st.FinishAcquisition(ctx, target, ok, retry, "why"); err != nil || !done {
			t.Fatalf("FinishAcquisition(%q) = %v, %v", target, done, err)
		}
	}
	// age moves every row's clock back, as if by had passed.
	age := func(by time.Duration, target string) {
		t.Helper()
		if _, err := st.pool.Exec(ctx, `UPDATE sighting_acquisitions SET last_attempt = last_attempt - make_interval(secs => $1),
			next_attempt = next_attempt - make_interval(secs => $1), finished_at = finished_at - make_interval(secs => $1)
			WHERE target = $2`, by.Seconds(), target); err != nil {
			t.Fatal(err)
		}
	}
	offer := func(want int64) {
		t.Helper()
		if n, err := st.ReofferAcquisitions(ctx, 100); err != nil || n != want {
			t.Fatalf("ReofferAcquisitions = %d, %v; want %d", n, err, want)
		}
	}
	claim := func(target string, want bool) {
		t.Helper()
		if ok, err := st.ClaimAcquisition(ctx, target, 30*time.Minute); err != nil || ok != want {
			t.Fatalf("ClaimAcquisition(%q) = %v, %v; want %v", target, ok, err, want)
		}
	}
	finish(failed, false, time.Hour)
	finish(gone, false, 24*time.Hour)
	finish(old, false, time.Hour)
	finish(acquired, true, 0)
	finish(waiting, false, time.Hour)
	offer(0) // nothing is due yet
	claim(failed, false)

	age(61*time.Minute, failed)
	age(31*time.Minute, lost) // its pass died: the lease ran out with no outcome
	age(25*time.Hour, gone)
	age(10*24*time.Hour, old)
	claim(failed, false) // due is not offered
	offer(2)
	offer(0) // an offer stands until it is taken

	rows, err := st.pool.Query(ctx, `SELECT subject FROM sightings WHERE attempted_at IS NULL ORDER BY subject`)
	if err != nil {
		t.Fatal(err)
	}
	subjects, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(subjects, " "), "pkg:github/evil/kit pkg:npm/lost"; got != want {
		t.Errorf("sightings offered again: %s; want %s", got, want)
	}
	for _, target := range []string{gone, old, acquired, waiting} {
		claim(target, false)
	}

	// Each further failure doubles the wait, until the tries run out.
	for attempt := 2; attempt <= maxAcquisitionAttempts; attempt++ {
		claim(failed, true)
		claim(failed, false)
		finish(failed, false, time.Hour)
		wait := time.Hour << (attempt - 1)
		age(wait-time.Minute, failed)
		offer(0)
		age(2*time.Minute, failed)
		if attempt < maxAcquisitionAttempts {
			offer(1)
		}
	}
	offer(0)
	claim(failed, false)
}
