// Package beamline tells beamline to forget what it has cached about files
// whose answer hopper has changed.
//
// Beamline holds a verdict for 72 hours at the edge and 90 days in Workers
// KV, so a review or a rescan that changes an answer would otherwise not
// reach callers for months. Its POST /v1/flush drops every cached answer for
// one artifact, in every data center, and costs a Cloudflare zone purge: so
// flushes are queued, sent one at a time at a fixed pace, and dropped (and
// counted) when the queue is full. A lost flush leaves an answer stale until
// it expires, which is what happened before this existed; it never holds up
// the commit that caused it.
//
// Every flush is logged, a summary of each interval is logged, and the
// counts are exported (metrics.go).
package beamline

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

const (
	// pace is the gap between flush requests: five a second, each a zone
	// purge of a few dozen URLs, far inside Cloudflare's purge rate limit
	// and enough for some 430,000 a day.
	pace = 200 * time.Millisecond
	// queueSize bounds the flushes waiting to be sent, about three and a
	// half hours of them at pace.
	queueSize = 1 << 16
	// attempts bounds how often one flush is tried when beamline or the way
	// to it fails; the wait between tries starts at retryWait and doubles.
	attempts  = 3
	retryWait = time.Second
	// timeout bounds one request: beamline answers a flush only once the
	// zone purge has, which it tries up to four times with a 10 s timeout.
	timeout = 60 * time.Second
	// summaryEvery is how often the counts are logged, when there are any.
	summaryEvery = 5 * time.Minute
	// levelNotice is hopper's notice level (cmd/hopper): kept where only
	// warnings are, as on FreeBSD, where Info is not logged at all. The
	// start and the summaries log at it, so the count of flushes is always
	// in the log; each flush logs at Info.
	levelNotice = slog.LevelInfo + 2
)

// Client queues flushes and sends them to one beamline deployment.
type Client struct {
	base  string // origin and any path prefix, without a trailing slash
	token string
	http  *http.Client
	queue chan string // encoded locator queries: sha256=… or purl=…

	// mu guards pending, interval and dropped.
	pending  map[string]bool // queued and not yet taken, so a burst is sent once
	interval counts          // since the last summary
	mu       sync.Mutex
	dropped  int64 // dropped since the process started, for the warning's pace
}

// counts is what the client did over one summary interval.
type counts struct {
	queued  map[string]int64 // by why: label, verdict
	flushed int64            // sent and acknowledged
	failed  int64            // given up on after attempts
	dropped int64            // turned away by a full queue
	evicted int64            // cached answers beamline reported dropping
}

// New returns a Client that flushes through the beamline at base, presenting
// token, which beamline requires of a flush.
func New(base, token string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return nil, fmt.Errorf("beamline: %q is not an http(s) URL without credentials or query", base)
	}
	if token == "" {
		return nil, errors.New("beamline: a token is required: beamline refuses an unauthenticated flush")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	c := &Client{
		base:     u.String(),
		token:    token,
		http:     &http.Client{Timeout: timeout},
		queue:    make(chan string, queueSize),
		pending:  map[string]bool{},
		interval: counts{queued: map[string]int64{}},
	}
	observeQueue(c.queue)
	return c, nil
}

// Flush queues a flush of each file, by digest and by release, without
// blocking. It has the shape [store.Store.OnChange] takes.
func (c *Client) Flush(ctx context.Context, changes []store.Change) {
	for _, ch := range changes {
		c.enqueue(ctx, url.Values{"sha256": {hex.EncodeToString(ch.SHA256)}}.Encode(), ch.Why)
		if ch.PURL != "" {
			c.enqueue(ctx, url.Values{"purl": {ch.PURL}}.Encode(), ch.Why)
		}
	}
}

func (c *Client) enqueue(ctx context.Context, locator, why string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending[locator] {
		return
	}
	select {
	case c.queue <- locator:
		c.pending[locator] = true
		c.interval.queued[why]++
		recordQueued(ctx, why)
		slog.DebugContext(ctx, "beamline: flush queued", "locator", locator, "why", why)
	default:
		c.dropped++
		c.interval.dropped++
		recordFlush(ctx, locator, "dropped", -1)
		// Once, then at every thousandth: a full queue is a backlog, and a
		// line per drop would bury the log. The summary counts them all.
		if c.dropped == 1 || c.dropped%1000 == 0 {
			slog.WarnContext(ctx, "beamline: flush queue full; dropping flushes (their answers stay cached until they expire)",
				"locator", locator, "why", why, "dropped_total", c.dropped, "queue", cap(c.queue))
		}
	}
}

// Run sends queued flushes, one each pace, and logs a summary every
// summaryEvery, until ctx is done.
func (c *Client) Run(ctx context.Context) {
	slog.Log(ctx, levelNotice, "beamline: flushing changed answers", "beamline", c.base, "pace", pace, "queue", queueSize)
	paced := time.NewTicker(pace)
	defer paced.Stop()
	summary := time.NewTicker(summaryEvery)
	defer summary.Stop()
	for {
		select {
		case <-ctx.Done():
			c.summarize(ctx)
			return
		case <-summary.C:
			c.summarize(ctx)
		case locator := <-c.queue:
			// Taken off the queue before it is sent: a change that lands
			// while this flush is in flight is queued again, not lost.
			c.mu.Lock()
			delete(c.pending, locator)
			c.mu.Unlock()
			c.send(ctx, locator)
			select {
			case <-ctx.Done():
			case <-paced.C:
			}
		}
	}
}

// summarize logs what the client did since the last summary, if anything,
// and starts the next interval.
func (c *Client) summarize(ctx context.Context) {
	c.mu.Lock()
	n := c.interval
	c.interval = counts{queued: map[string]int64{}}
	c.mu.Unlock()
	busy := n.flushed+n.failed+n.dropped > 0
	for _, q := range n.queued {
		busy = busy || q > 0
	}
	if !busy {
		return
	}
	slog.Log(ctx, levelNotice, "beamline: flush summary", "interval", summaryEvery,
		"queued_label", n.queued["label"], "queued_verdict", n.queued["verdict"],
		"flushed", n.flushed, "failed", n.failed, "dropped", n.dropped,
		"cached_answers_evicted", n.evicted, "backlog", len(c.queue))
}

// send flushes one locator, trying again when beamline or the way to it
// fails, and logs the outcome.
func (c *Client) send(ctx context.Context, locator string) {
	start := time.Now()
	wait := retryWait
	var err error
	for attempt := 1; attempt <= attempts; attempt++ {
		var (
			evicted int64
			retry   bool
		)
		evicted, retry, err = c.post(ctx, locator)
		if err == nil {
			c.mu.Lock()
			c.interval.flushed++
			c.interval.evicted += evicted
			c.mu.Unlock()
			recordFlush(ctx, locator, "ok", evicted)
			slog.InfoContext(ctx, "beamline: flushed", "locator", locator, "cached_answers_evicted", evicted,
				"attempts", attempt, "ms", time.Since(start).Milliseconds())
			return
		}
		if ctx.Err() != nil {
			return // shutting down: not beamline's failure, and not counted as one
		}
		if !retry || attempt == attempts {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait *= 2
	}
	c.mu.Lock()
	c.interval.failed++
	c.mu.Unlock()
	recordFlush(ctx, locator, "error", -1)
	slog.WarnContext(ctx, "beamline: flush failed; the answer stays cached until it expires",
		"locator", locator, "ms", time.Since(start).Milliseconds(), "error", err)
}

// post sends one flush. It returns how many cached answers beamline dropped,
// and on failure whether another try is worthwhile: a refusal (4xx other
// than 429) would be refused again.
func (c *Client) post(ctx context.Context, locator string) (evicted int64, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/flush?"+locator, http.NoBody)
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "hopper")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, ctx.Err() == nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body
	// A flush's answer is a few hundred bytes of JSON; anything past the
	// limit is read away so the connection can be reused.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_, _ = io.Copy(io.Discard, resp.Body) //nolint:errcheck // draining for reuse
	if err != nil {
		return 0, ctx.Err() == nil, fmt.Errorf("beamline: reading the answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		if len(body) > 512 {
			body = body[:512]
		}
		err = fmt.Errorf("beamline: status %d: %s", resp.StatusCode, body)
		return 0, resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500, err
	}
	// The count is for the log; a body that does not carry it still means
	// the flush went through.
	var answer struct {
		KeysDropped int64 `json:"keys_dropped"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		slog.DebugContext(ctx, "beamline: flush answer unreadable", "locator", locator, "error", err)
	}
	return answer.KeysDropped, false, nil
}
