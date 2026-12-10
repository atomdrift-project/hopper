package beamline

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// The flush counter says which flushes found a cached answer, by kind of
// locator, so the hit rate can be read off; refusals and drops say neither.
func TestRecordFlush(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	ctx := context.Background()
	recordFlush(ctx, "purl=pkg%3Apypi%2Fty%401.0.0", "label", "ok", 2)
	recordFlush(ctx, "sha256=ab", "verdict", "ok", 0)
	recordFlush(ctx, "sha256=ab", "verdict", "error", -1)

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				continue
			}
			for _, p := range sum.DataPoints {
				var kv []string
				for _, a := range p.Attributes.ToSlice() {
					kv = append(kv, string(a.Key)+"="+a.Value.String())
				}
				got[m.Name] = append(got[m.Name], fmt.Sprintf("%s:%d", strings.Join(kv, ","), p.Value))
			}
			slices.Sort(got[m.Name])
		}
	}
	want := map[string][]string{
		"hopper.beamline_flush": {
			"by=purl,evicted=yes,outcome=ok,why=label:1",
			"by=sha256,evicted=no,outcome=ok,why=verdict:1",
			"by=sha256,outcome=error,why=verdict:1",
		},
		"hopper.beamline_flush_evicted": {"by=purl:2"},
	}
	for name, w := range want {
		if !slices.Equal(got[name], w) {
			t.Errorf("%s: %q, want %q", name, got[name], w)
		}
	}
}
