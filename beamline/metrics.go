package beamline

import (
	"context"
	"log/slog"
	"strings"
	"sync"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// In Prometheus, as the grafana repo graphs them:
//
//	hopper_beamline_flush_total{outcome="ok|error|dropped", by="sha256|purl", evicted="yes|no"}
//	hopper_beamline_flush_queued_total{why="label|verdict"}
//	hopper_beamline_flush_queue
//	hopper_beamline_flush_evicted_total
var (
	meter = sync.OnceValue(func() metric.Meter { return otel.Meter("github.com/atomdrift-project/hopper/beamline") })

	flushes = sync.OnceValue(func() metric.Int64Counter {
		c, err := meter().Int64Counter("hopper.beamline_flush",
			metric.WithDescription("Beamline cache flushes by outcome: ok, error (given up after retries), dropped (queue full)."))
		if err != nil {
			slog.Warn("beamline: flush counter unavailable", "error", err)
			return nil
		}
		return c
	})

	evictedAnswers = sync.OnceValue(func() metric.Int64Counter {
		c, err := meter().Int64Counter("hopper.beamline_flush_evicted",
			metric.WithDescription("Cached answers beamline reported dropping in answer to hopper's flushes (keys_dropped)."))
		if err != nil {
			slog.Warn("beamline: evicted counter unavailable", "error", err)
			return nil
		}
		return c
	})

	queued = sync.OnceValue(func() metric.Int64Counter {
		c, err := meter().Int64Counter("hopper.beamline_flush_queued",
			metric.WithDescription("Beamline cache flushes queued, by why the answer changed: label (a review) or verdict (a rescan)."))
		if err != nil {
			slog.Warn("beamline: queued counter unavailable", "error", err)
			return nil
		}
		return c
	})
)

// recordFlush counts one flush of locator by outcome and by the kind of
// locator. An acknowledged flush (evicted >= 0) also says whether beamline
// held anything to drop, and adds what it dropped to the evicted counter, so
// the share of flushes that found a cached answer can be read off.
func recordFlush(ctx context.Context, locator, outcome string, evicted int64) {
	by, _, _ := strings.Cut(locator, "=")
	attrs := []attribute.KeyValue{attribute.String("outcome", outcome), attribute.String("by", by)}
	if evicted >= 0 {
		hit := "no"
		if evicted > 0 {
			hit = "yes"
		}
		attrs = append(attrs, attribute.String("evicted", hit))
	}
	if c := flushes(); c != nil {
		c.Add(ctx, 1, metric.WithAttributes(attrs...))
	}
	if c := evictedAnswers(); c != nil && evicted > 0 {
		c.Add(ctx, evicted, metric.WithAttributes(attribute.String("by", by)))
	}
}

func recordQueued(ctx context.Context, why string) {
	if c := queued(); c != nil {
		c.Add(ctx, 1, metric.WithAttributes(attribute.String("why", why)))
	}
}

// observeQueue exports how many flushes are waiting to be sent. A process
// runs one Client; a second would report its own queue beside the first.
func observeQueue(queue chan string) {
	_, err := meter().Int64ObservableGauge("hopper.beamline_flush_queue",
		metric.WithDescription("Beamline cache flushes waiting to be sent."),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			o.Observe(int64(len(queue)))
			return nil
		}))
	if err != nil {
		slog.Warn("beamline: queue gauge unavailable", "error", err)
	}
}
