package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

// TestRegisterMetrics wires the dashboard instruments to an isolated meter and
// Prometheus registry (so the global OTel state other tests touch can't leak
// in), registers them against an in-memory dashboard, and scrapes the registry.
// It asserts the local-worker liveness gauge and a per-worker series render, and
// pins the exact exported metric names — OTel mangles dots and appends unit
// suffixes — so the alert rules in scripts/prometheus-hopper-alerts.yml stay in
// step with the instrument definitions.
func TestRegisterMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	exporter, err := otelprom.New(otelprom.WithRegisterer(reg))
	if err != nil {
		t.Fatalf("prometheus exporter: %v", err)
	}
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(exporter))
	t.Cleanup(func() {
		if err := provider.Shutdown(context.Background()); err != nil {
			t.Logf("meter provider shutdown: %v", err)
		}
	})

	wd := &webDashboard{}

	// Local scan worker reported down.
	litmus := &litmusServer{}
	litmus.setHealth(false, "test: crashed", "")
	wd.litmus = litmus

	// One remote worker last seen a while ago, plus some ingest progress.
	tracker := newWorkerTracker()
	tracker.workers["edge:10.0.0.5"] = &workerStats{
		LastSeen: time.Now().Add(-90 * time.Second),
		Slots:    4, ActiveClaims: 2, Analyzed: 1234, Errors: 5, RSSMB: 512,
	}
	wd.tracker = tracker

	var progress loadProgress
	progress.analyzed.Store(99)
	progress.walked.Store(4242)
	progress.insertFails[causeLockTimeout].Store(7)
	wd.progress = &progress

	if err := wd.registerMetrics(provider.Meter(meterName)); err != nil {
		t.Fatalf("registerMetrics: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody)
	rec := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("scrape status = %d", rec.Code)
	}
	body := rec.Body.String()

	// Exact exported names the alert rules depend on (OTel maps dots to
	// underscores and appends unit suffixes; the dimensionless gauges must NOT
	// gain a _ratio suffix).
	want := []string{
		"hopper_local_worker_up{",
		"hopper_worker_last_seen_age_seconds{",
		`worker="edge:10.0.0.5"`,
		"hopper_analyzed_total",
		"hopper_walk_files_total",
		`hopper_insert_failures_total{cause="lock_timeout"`,
	}
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("scrape missing %q\n---\n%s", w, metricLines(body, "hopper_"))
		}
	}
	if strings.Contains(body, "hopper_local_worker_up_ratio") {
		t.Error("local_worker_up gained a _ratio suffix; drop its unit")
	}
	// The local worker was reported down, so the gauge must read 0.
	for ln := range strings.SplitSeq(body, "\n") {
		if strings.HasPrefix(ln, "hopper_local_worker_up{") && !strings.HasSuffix(ln, " 0") {
			t.Errorf("local_worker_up not 0 while down: %s", ln)
		}
	}
}

func TestEnumerationFailureMetric(t *testing.T) {
	reg := prometheus.NewRegistry()
	exporter, err := otelprom.New(otelprom.WithRegisterer(reg))
	if err != nil {
		t.Fatal(err)
	}
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(exporter))
	t.Cleanup(func() {
		if err := provider.Shutdown(context.Background()); err != nil {
			t.Logf("meter provider shutdown: %v", err)
		}
	})
	if err := (&webDashboard{}).registerMetrics(provider.Meter(meterName)); err != nil {
		t.Fatal(err)
	}
	// A pool whose root cannot be walked is the one failure left.
	dir := filepath.Join(t.TempDir(), "pool")
	t.Cleanup(func() {
		enumerationHealth.mu.Lock()
		delete(enumerationHealth.failed, enumerationKey{dir, true})
		delete(enumerationHealth.failed, enumerationKey{dir, false})
		delete(enumerationHealth.skipped, enumerationKey{dir, true})
		delete(enumerationHealth.skipped, enumerationKey{dir, false})
		enumerationHealth.mu.Unlock()
	})
	original := classifyFiles
	t.Cleanup(func() { classifyFiles = original })
	classifyFiles = func(context.Context, []string) (map[string]string, error) { return map[string]string{}, nil }
	stream := startEnumeration(t.Context(), dir, time.Time{}, nil)
	if err := <-stream.done; err == nil {
		t.Fatal("expected enumeration failure")
	}
	setEnumerationHealth(dir, false, true)
	scrape := func() string {
		r := httptest.NewRecorder()
		promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(r, httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody))
		return r.Body.String()
	}
	full := `hopper_walk_enumeration_failed{dir="` + dir + `",kind="full",`
	if body := scrape(); !strings.Contains(metricLines(body, full), "} 1") {
		t.Fatalf("missing failed full walk: %s", body)
	}
	mustMkdirAll(t, dir)
	mustWriteFile(t, filepath.Join(dir, "sample.bin"), []byte("an unclassified sample"))
	stream = startEnumeration(t.Context(), dir, time.Time{}, nil)
	if err := <-stream.done; err != nil {
		t.Fatal(err)
	}
	if body := scrape(); !strings.Contains(metricLines(body, full), "} 0") {
		t.Fatalf("missing recovered full walk: %s", body)
	}

	// A batch postdoc cannot classify is skipped, and counted by reason.
	unclassified := `hopper_walk_skipped_files{dir="` + dir + `",kind="full",`
	if lines := metricLines(scrape(), unclassified); !strings.Contains(lines, `reason="unclassified"`) || strings.Contains(lines, "} 1") {
		t.Fatalf("want zero skips after a clean walk, got:\n%s", lines)
	}
	classifyFiles = func(context.Context, []string) (map[string]string, error) { return nil, errors.New("failed") }
	stream = startEnumeration(t.Context(), dir, time.Time{}, nil)
	if err := <-stream.done; err != nil {
		t.Fatalf("a failed classify batch must not fail the walk: %v", err)
	}
	body := scrape()
	var found bool
	for ln := range strings.SplitSeq(metricLines(body, unclassified), "\n") {
		if strings.Contains(ln, `reason="unclassified"`) {
			found = strings.HasSuffix(ln, "} 1")
		}
	}
	if !found || !strings.Contains(metricLines(body, full), "} 0") {
		t.Fatalf("want one unclassified skip and a healthy walk: %s", body)
	}
}

// TestClassifyInsertFailure pins the SQLSTATE-to-cause mapping the insert
// failure metric depends on. Lock contention (55P03 / SQLite "database is
// locked") is the case the 2026-06-14 silent ingestion outage hinged on, so it
// gets explicit coverage alongside the other transient and permanent classes.
func TestClassifyInsertFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want insertFailCause
	}{
		{"nil", nil, causeOther},
		{"lock_timeout", &pgconn.PgError{Code: "55P03"}, causeLockTimeout},
		{"statement_timeout", &pgconn.PgError{Code: "57014"}, causeStatementTimeout},
		{"serialization", &pgconn.PgError{Code: "40001"}, causeSerialization},
		{"deadlock", &pgconn.PgError{Code: "40P01"}, causeDeadlock},
		{"constraint", &pgconn.PgError{Code: "23505"}, causeConstraint},
		{"data", &pgconn.PgError{Code: "22021"}, causeData},
		{"connection", &pgconn.PgError{Code: "08006"}, causeConnection},
		{"context_deadline", fmt.Errorf("insert: %w", context.DeadlineExceeded), causeContext},
		{"context_canceled", context.Canceled, causeContext},
		{"sqlite_locked", errors.New("database is locked"), causeLockTimeout},
		{"unknown", errors.New("disk full"), causeOther},
		{"wrapped_pg", fmt.Errorf("batch insert: %w", &pgconn.PgError{Code: "55P03"}), causeLockTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyInsertFailure(tt.err); got != tt.want {
				t.Errorf("classifyInsertFailure(%v) = %s, want %s", tt.err, got, tt.want)
			}
		})
	}
}

// metricLines returns the body lines mentioning prefix, for failure context.
func metricLines(body, prefix string) string {
	var b strings.Builder
	for ln := range strings.SplitSeq(body, "\n") {
		if strings.HasPrefix(ln, prefix) {
			b.WriteString(ln)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// TestRetryDBAccessRecordsRetries pins hopper_db_retries_total — its exported
// name and both label keys — and covers the wiring end to end rather than just
// the recorder, because the wiring is the point. A store that hits a lock
// timeout and then succeeds returns no error and logs only at warn level, so
// before this counter existed that case was invisible to Prometheus: the
// throughput was gone and nothing recorded where it went. The dashboard's "DB
// retries by cause" panel and any alert on it read these exact strings.
//
// It binds the counter to an isolated meter through newDBRetryCounter rather
// than installing a global meter provider. Installing one here would be worse
// than untidy: OTel retroactively delegates every instrument the suite already
// created on the global no-op provider to the newly installed one, which drags
// unrelated collectors (obs.PoolStats among them) into this registry.
func TestRetryDBAccessRecordsRetries(t *testing.T) {
	reg := prometheus.NewRegistry()
	exporter, err := otelprom.New(otelprom.WithRegisterer(reg))
	if err != nil {
		t.Fatalf("prometheus exporter: %v", err)
	}
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(exporter))
	t.Cleanup(func() {
		if err := provider.Shutdown(context.Background()); err != nil {
			t.Logf("meter provider shutdown: %v", err)
		}
	})

	// Claim the sync.Once so recordDBRetry uses this counter rather than
	// creating its own against the global provider. The instrument definition
	// still comes from production code, so a rename there fails this test.
	dbRetryOnce.Do(func() {})
	dbRetryCount = newDBRetryCounter(provider.Meter(meterName))
	t.Cleanup(func() { dbRetryCount = nil })

	// Fail once with a lock timeout (55P03), then succeed — the exact shape of
	// the member-upsert contention seen on the publisher on 2026-08-21.
	calls := 0
	_, err = retryDBAccess(context.Background(), "store result", strings.Repeat("a", 64),
		func(context.Context) (struct{}, error) {
			calls++
			if calls == 1 {
				return struct{}{}, fmt.Errorf("store: %w", &pgconn.PgError{Code: "55P03"})
			}
			return struct{}{}, nil
		})
	if err != nil {
		t.Fatalf("retryDBAccess returned %v, want success on the second attempt", err)
	}
	if calls != 2 {
		t.Fatalf("fn called %d times, want 2", calls)
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody)
	rec := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("scrape status = %d", rec.Code)
	}
	body := rec.Body.String()

	for _, want := range []string{
		"hopper_db_retries_total{",
		`cause="lock_timeout"`,
		`op="store result"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape missing %q\n---\n%s", want, metricLines(body, "hopper_db_"))
		}
	}
}

// TestSampleAgeHistograms pins the exported names, unit suffix, and label keys
// of the two queue-lag histograms. The Grafana panels and any alert on them
// read `hopper_claim_sample_age_seconds_{sum,count,bucket}` and
// `hopper_commit_sample_age_seconds_*` by hand, so an instrument rename here is
// a silently blank panel there — which is precisely the failure mode these
// metrics exist to prevent.
//
// It also asserts that a zero createdAt records nothing. A row with no
// creation timestamp would otherwise report an age measured from the Go zero
// time, and a single such observation drags the average past any threshold
// anyone would set on it.
//
// Binds to an isolated meter through newSampleAgeHistogram for the reason
// TestRetryDBAccessRecordsRetries documents.
func TestSampleAgeHistograms(t *testing.T) {
	reg := prometheus.NewRegistry()
	exporter, err := otelprom.New(otelprom.WithRegisterer(reg))
	if err != nil {
		t.Fatalf("prometheus exporter: %v", err)
	}
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(exporter))
	t.Cleanup(func() {
		if err := provider.Shutdown(context.Background()); err != nil {
			t.Logf("meter provider shutdown: %v", err)
		}
	})

	meter := provider.Meter(meterName)
	claimAgeOnce.Do(func() {})
	claimAgeHist = newSampleAgeHistogram(meter, claimAgeName, claimAgeDesc)
	commitAgeOnce.Do(func() {})
	commitAgeHist = newSampleAgeHistogram(meter, commitAgeName, commitAgeDesc)
	t.Cleanup(func() { claimAgeHist, commitAgeHist = nil, nil })

	ctx := context.Background()
	now := time.Now()
	// A day-old sample handed out from the main backlog, and a month-old one
	// from the stale-traits tier: the two the tier label must keep apart.
	recordClaimAge(ctx, tierUnanalyzed, now.Add(-24*time.Hour), now)
	recordClaimAge(ctx, tierRescanAge, now.Add(-30*24*time.Hour), now)
	recordClaimAge(ctx, tierUnanalyzed, time.Time{}, now) // no created_at: skipped
	recordCommitAge(ctx, false, now.Add(-25*time.Hour), now)
	recordCommitAge(ctx, true, now.Add(-90*24*time.Hour), now)
	recordCommitAge(ctx, false, time.Time{}, now) // no created_at: skipped

	req := httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody)
	rec := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("scrape status = %d", rec.Code)
	}
	body := rec.Body.String()

	for _, want := range []string{
		`hopper_claim_sample_age_seconds_count{`,
		`tier="unanalyzed"`,
		`tier="rescan_age"`,
		"hopper_claim_sample_age_seconds_sum{",
		"hopper_claim_sample_age_seconds_bucket{",
		`hopper_commit_sample_age_seconds_count{kind="first"`,
		`hopper_commit_sample_age_seconds_count{kind="renewal"`,
		"hopper_commit_sample_age_seconds_sum{",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape missing %q\n---\n%s", want, metricLines(body, "hopper_c"))
		}
	}

	// The skipped zero-time observations must not appear in the counts: one
	// observation per labelled series, no more.
	for _, ln := range []string{
		`hopper_claim_sample_age_seconds_count{otel_scope_name="` + meterName + `",otel_scope_schema_url="",otel_scope_version="",tier="unanalyzed"} 1`,
		`hopper_commit_sample_age_seconds_count{kind="first",otel_scope_name="` + meterName + `",otel_scope_schema_url="",otel_scope_version=""} 1`,
	} {
		if !strings.Contains(body, ln) {
			t.Errorf("want exactly one observation, missing %q\n---\n%s", ln, metricLines(body, "hopper_c"))
		}
	}

	// The day-old claim must land below the 3-day boundary and above the 12-hour
	// one — proof the ladder is in seconds and spans the range a real backlog
	// occupies, not the sub-second ladder a latency histogram would use.
	if !strings.Contains(body, `le="43200"`) || !strings.Contains(body, `le="259200"`) {
		t.Errorf("sample-age buckets are not the week-scale ladder\n---\n%s",
			metricLines(body, "hopper_claim_sample_age_seconds_bucket"))
	}
}
