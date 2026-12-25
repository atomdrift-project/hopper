package store

import (
	"fmt"
	"testing"
	"time"
)

func TestDiscoverySnapshot(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	source, revision := "fixture", "v1"
	poll := func(at time.Time, rows ...Sighting) {
		t.Helper()
		if err := st.BeginDiscoveryPoll(ctx, source, revision, at); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AddDiscoverySnapshot(ctx, source, revision, at, rows); err != nil {
			t.Fatal(err)
		}
	}
	poll(now)
	newRow := Sighting{
		Source: source, Operator: source, Subject: "pkg:npm/test-discovery", Affected: "1", Claim: "malicious",
		Discovery: &SightingTiming{Revision: revision, ObservedAt: now.Add(2 * time.Minute), ReportedAt: now.Add(-time.Hour)},
	}
	second := now.Add(time.Minute)
	poll(second, newRow)
	var timing SightingTiming
	if err := st.pool.QueryRow(ctx, `SELECT discovery FROM sightings WHERE source=$1`, source).Scan(&timing); err != nil {
		t.Fatal(err)
	}
	if !timing.LastAbsentAt.Equal(now) || !timing.ObservedAt.Equal(newRow.Discovery.ObservedAt) {
		t.Fatalf("bad evidence %+v", timing)
	}
	if err := st.BeginDiscoveryPoll(ctx, source, revision, second); err != nil {
		t.Fatal(err)
	}
	if n, err := st.AddDiscoverySnapshot(ctx, source, revision, second, []Sighting{newRow}); err != nil || n != 0 {
		t.Fatalf("retry = %d %v", n, err)
	}
	third := now.Add(3 * time.Minute)
	if err := st.BeginDiscoveryPoll(ctx, source, revision, third); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddDiscoverySnapshot(ctx, source, revision, third, nil); err == nil {
		t.Fatal("accepted an incomplete snapshot")
	}
	var healthy bool
	err := st.pool.QueryRow(ctx, `SELECT healthy FROM discovery_coverage WHERE source=$1`, source).Scan(&healthy)
	if err != nil || healthy {
		t.Fatalf("incomplete poll became healthy: %v %v", healthy, err)
	}
	if _, err := st.AddDiscoverySnapshot(ctx, source, revision, second, nil); err == nil {
		t.Fatal("accepted a superseded poll")
	}
	earlier := *newRow.Discovery
	earlier.ObservedAt, earlier.ReportedAt = now.Add(-time.Minute), now.Add(-2*time.Hour)
	newRow.Discovery = &earlier
	if _, err := st.AddSightings(ctx, []Sighting{newRow}); err != nil {
		t.Fatal(err)
	}
	timing = SightingTiming{}
	if err := st.pool.QueryRow(ctx, `SELECT discovery FROM sightings WHERE source=$1`, source).Scan(&timing); err != nil {
		t.Fatal(err)
	}
	if !timing.LastAbsentAt.IsZero() || !timing.ObservedAt.Equal(earlier.ObservedAt) || timing.ChangedAt.IsZero() || timing.ReportedAt.Equal(earlier.ReportedAt) {
		t.Fatalf("earlier observation or changed date lost: %+v", timing)
	}
	if _, err := st.Retract(ctx, []SightingKey{{Source: source, Subject: newRow.Subject, Affected: "1"}}); err != nil {
		t.Fatal(err)
	}
	var withdrawn bool
	if err := st.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM discovery_withdrawals WHERE source=$1)`, source).Scan(&withdrawn); err != nil || !withdrawn {
		t.Fatalf("lost withdrawn accusation: %v %v", withdrawn, err)
	}
}

func TestDiscoveryRecordsIndependentDetection(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	sha := digestOf("package bytes")
	a := Arrival{
		SHA256: sha, Size: 4000, Path: "new/npm/p.tgz", Feed: "npmjs.org",
		Name: "pkg:npm/test-discovery", Version: "1",
		Provenance: []byte(`{"fetch":{"independent":true},"package":{"purl":"pkg:npm/test-discovery@1"}}`),
	}
	ingest(ctx, t, st, QueueNew, a)
	r := archive()
	r.write(ctx, t, st)
	inputs, err := st.DiscoveryEvidence(ctx, [][]byte{sha}, []string{"pilot"})
	if err != nil || len(inputs.Samples) != 1 || !inputs.Samples[0].Eligible || inputs.Samples[0].DetectedAt == nil ||
		len(inputs.Claims) != 0 || time.Since(*inputs.Samples[0].DetectedAt) > time.Minute {
		t.Fatalf("missing independent detection: %+v, %v, %v", inputs.Samples, inputs.Claims, err)
	}
	detected := *inputs.Samples[0].DetectedAt
	r.write(ctx, t, st)
	inputs, err = st.DiscoveryEvidence(ctx, [][]byte{sha}, nil)
	if err != nil || !inputs.Samples[0].DetectedAt.Equal(detected) {
		t.Fatalf("replay moved the initial detection: %+v, %v", inputs.Samples, err)
	}
	g := Sighting{Source: "legacy", Subject: a.Name, Affected: a.Version, Claim: "malicious"}
	if _, err := st.AddSightings(ctx, []Sighting{g}); err != nil {
		t.Fatal(err)
	}
	inputs, err = st.DiscoveryEvidence(ctx, [][]byte{sha}, nil)
	if err != nil || len(inputs.Claims[a.Name]) != 1 {
		t.Fatalf("discovery missed an applicable legacy claim: %+v %v", inputs.Claims, err)
	}
	if _, err := st.SetLabel(ctx, sha, Relabel{Label: "good", Source: "triage"}); err != nil {
		t.Fatal(err)
	}
	inputs, err = st.DiscoveryEvidence(ctx, [][]byte{sha}, nil)
	if err != nil || inputs.Samples[0].DetectedAt != nil || !inputs.Samples[0].Excluded {
		t.Fatalf("overturned verdict kept detection: %+v %v", inputs.Samples, err)
	}
}

func TestDiscoveryUpgradePreservesLegacyDates(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	if _, err := st.pool.Exec(ctx, `
		DROP TABLE discovery_coverage, discovery_withdrawals;
		DROP TRIGGER discovery_review ON samples;
		DROP TRIGGER discovery_withdrawal ON sightings;
		ALTER TABLE samples DROP COLUMN first_hostile_at, DROP COLUMN acquired_independently,
			DROP COLUMN discovery_identity_ambiguous;
		ALTER TABLE sightings DROP COLUMN discovery;
		INSERT INTO sightings (subject, source, published_at, first_seen)
			VALUES ('pkg:npm/legacy', 'legacy', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z');
	`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := st.upgradeDiscovery(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var noDiscovery bool
	var published, seen time.Time
	if err := st.pool.QueryRow(ctx, `SELECT discovery IS NULL, published_at, first_seen FROM sightings`).Scan(&noDiscovery, &published, &seen); err != nil {
		t.Fatal(err)
	}
	if !noDiscovery || published.UTC().Day() != 1 || seen.UTC().Day() != 2 {
		t.Fatalf("legacy evidence changed: %v %v %v", noDiscovery, published, seen)
	}
}

// A source that changes what it lists takes a new revision. The claims its old
// one made, and the new one does not, must not read as an incomplete listing.
func TestDiscoverySnapshotNewRevision(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	source := "revised"
	row := func(subject, revision string, at time.Time) Sighting {
		return Sighting{
			Source: source, Operator: source, Subject: subject, Affected: "*", Claim: "malicious",
			Discovery: &SightingTiming{Revision: revision, ObservedAt: at},
		}
	}
	const kept, misread = "pkg:chrome/abcdefghijklmnopabcdefghijklmnop", "pkg:chrome/firefox"
	for i, poll := range []struct {
		revision string
		subjects []string
	}{
		{"v1", []string{kept, misread}},
		{"v2", []string{kept}},
		{"v2", []string{kept}},
	} {
		at := now.Add(time.Duration(i) * time.Minute)
		var rows []Sighting
		for _, subject := range poll.subjects {
			rows = append(rows, row(subject, poll.revision, at))
		}
		if err := st.BeginDiscoveryPoll(ctx, source, poll.revision, at); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AddDiscoverySnapshot(ctx, source, poll.revision, at, rows); err != nil {
			t.Errorf("poll %d (%s) was not certified: %v", i, poll.revision, err)
		}
	}
}

// A source may take a claim back. The rest of its listing must still certify,
// the claim must stay in the ledger, and a listing that lost most of its claims
// must still be refused without withdrawing anything.
func TestDiscoverySnapshotWithdrawal(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	const source, revision, listed = "retracting", "v1", 40
	poll := func(minute, claims int) error {
		t.Helper()
		at := now.Add(time.Duration(minute) * time.Minute)
		rows := make([]Sighting, claims)
		for i := range rows {
			rows[i] = Sighting{
				Source: source, Operator: source, Subject: fmt.Sprintf("pkg:npm/claim-%d", i), Affected: "*", Claim: "malicious",
				Discovery: &SightingTiming{Revision: revision, ObservedAt: at},
			}
		}
		if err := st.BeginDiscoveryPoll(ctx, source, revision, at); err != nil {
			t.Fatal(err)
		}
		_, err := st.AddDiscoverySnapshot(ctx, source, revision, at, rows)
		return err
	}
	held := func() (total, monitored int) {
		t.Helper()
		if err := st.pool.QueryRow(ctx, `SELECT count(*), count(discovery) FROM sightings WHERE source = $1`, source).
			Scan(&total, &monitored); err != nil {
			t.Fatal(err)
		}
		return total, monitored
	}
	for i, claims := range []int{listed, listed - 1, listed - 1} {
		if err := poll(i, claims); err != nil {
			t.Fatalf("poll %d listing %d claims was not certified: %v", i, claims, err)
		}
	}
	if total, monitored := held(); total != listed || monitored != listed-1 {
		t.Fatalf("after a withdrawal: %d claims, %d monitored; want %d and %d", total, monitored, listed, listed-1)
	}
	for minute, claims := range []int{listed / 2, 0} {
		if err := poll(10+minute, claims); err == nil {
			t.Errorf("certified a listing cut to %d claims", claims)
		}
	}
	if _, monitored := held(); monitored != listed-1 {
		t.Errorf("a refused snapshot withdrew claims: %d monitored, want %d", monitored, listed-1)
	}
	if err := poll(20, listed); err != nil {
		t.Errorf("a claim listed again was not certified: %v", err)
	}
	if _, monitored := held(); monitored != listed {
		t.Errorf("a claim listed again is not monitored: %d of %d", monitored, listed)
	}
}
