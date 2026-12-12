package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

// Each worker's rules age comes from the commit time uploads recorded for the
// ruleset it names, by the five characters older builds send or the whole
// commit newer ones do. A worker whose rules nothing dates, or that names none
// a ruleset could be, reads rules_dated 0 and has no age, so an alert can tell
// "old rules" from "rules we cannot see" and page on both. A name hopper knows
// only from uploads, such as a postdoc server's uploader, has said nothing of
// its rules and reads neither.
func TestWorkerRulesAge(t *testing.T) {
	api, _, pool := verdictAPI(t)
	ctx := t.Context()
	now := time.Now()
	fresh, stale := now.Add(-2*time.Hour).UTC().Truncate(time.Second), now.Add(-8*24*time.Hour).UTC().Truncate(time.Second)
	for _, row := range []struct {
		ruleset string
		at      time.Time
		feed    string
	}{
		{"b8b45d723ac354d11a4cbfceadd154e204eda804", fresh, "zero-day"},
		{"d16ff354d6f29a44385873833cb83c3ff30c6120", stale, "zero-day"},
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO rulesets (ruleset, committed_at, feed) VALUES ($1, $2, $3)`,
			row.ruleset, row.at, row.feed); err != nil {
			t.Fatal(err)
		}
	}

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

	tracker := newWorkerTracker()
	for name, traits := range map[string]string{
		"current":  "b8b45",
		"full":     "b8b45d723ac354d11a4cbfceadd154e204eda804",
		"old":      "d16ff",
		"undated":  "84b73",
		"nothing":  "",
		"injected": "b8b45%' OR 1=1",
	} {
		tracker.workers[name] = &workerStats{LastSeen: now, Version: "0.9.12", Traits: traits}
	}
	tracker.recordResult("uploader", false)
	wd := &webDashboard{}
	wd.configure(&loadProgress{}, nil, tracker, api, time.Now(), 1, "", nil)
	if err := wd.registerMetrics(provider.Meter(meterName)); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody))
	body := rec.Body.String()

	value := func(metric, worker string) (float64, bool) {
		for line := range strings.SplitSeq(body, "\n") {
			if strings.HasPrefix(line, metric+"{") && strings.Contains(line, `worker="`+worker+`"`) {
				v, err := strconv.ParseFloat(line[strings.LastIndexByte(line, ' ')+1:], 64)
				if err != nil {
					t.Fatalf("%s: %v", line, err)
				}
				return v, true
			}
		}
		return 0, false
	}
	for worker, want := range map[string]time.Time{"current": fresh, "full": fresh, "old": stale} {
		age, ok := value("hopper_worker_rules_age_seconds", worker)
		if !ok {
			t.Fatalf("no rules age for %s\n%s", worker, metricLines(body, "hopper_worker_rules"))
		}
		if wantAge := time.Since(want).Seconds(); age < wantAge-60 || age > wantAge+60 {
			t.Errorf("%s rules age %.0fs, want about %.0fs", worker, age, wantAge)
		}
		if dated, _ := value("hopper_worker_rules_dated", worker); dated != 1 {
			t.Errorf("%s rules_dated %v, want 1", worker, dated)
		}
	}
	if !strings.Contains(metricLines(body, "hopper_worker_rules_age_seconds"), `feed="zero-day"`) {
		t.Errorf("rules age carries no feed\n%s", metricLines(body, "hopper_worker_rules"))
	}
	for _, worker := range []string{"undated", "nothing", "injected"} {
		if _, ok := value("hopper_worker_rules_age_seconds", worker); ok {
			t.Errorf("%s has a rules age", worker)
		}
		if dated, ok := value("hopper_worker_rules_dated", worker); !ok || dated != 0 {
			t.Errorf("%s rules_dated %v (present %v), want 0", worker, dated, ok)
		}
	}
	for _, metric := range []string{"hopper_worker_rules_age_seconds", "hopper_worker_rules_dated"} {
		if v, ok := value(metric, "uploader"); ok {
			t.Errorf("upload-only uploader has %s %v", metric, v)
		}
	}
}

func TestIsCommitPrefix(t *testing.T) {
	for s, want := range map[string]bool{
		"b8b45": true, "b8b45d723ac354d11a4cbfceadd154e204eda804": true,
		"": false, "b8b4": false, "B8B45": false, "b8b45%": false, "g8b45": false,
		"b8b45d723ac354d11a4cbfceadd154e204eda8040": false,
	} {
		if got := isCommitPrefix(s); got != want {
			t.Errorf("isCommitPrefix(%q) = %v", s, got)
		}
	}
}
