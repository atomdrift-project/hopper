// Package beamline tells beamline to forget what it has cached about files
// whose answer hopper has changed.
//
// Beamline holds a verdict for 72 hours at the edge and 90 days in Workers
// KV, so a review or a rescan that changes an answer would otherwise not
// reach callers for months. Its POST /v1/flush drops every cached answer for
// one artifact, in every data center, and costs a Cloudflare zone purge: so
// flushes are queued, sent one at a time, and dropped (and counted) when
// their queue is full. A lost flush leaves an answer stale until it expires,
// which is what happened before this existed; it never holds up the commit
// that caused it.
//
// Reviews and rescans queue apart, and a review is always sent first. A
// review is a person's or cyclotron's ruling, a few a minute, and the reason
// a caller looks a file up again; a rescan of the corpus can announce
// thousands a minute. In one queue the rescans filled it and the reviews
// behind them were dropped (2026-12-09).
//
// Each review's flush is logged at notice, so it is in the log wherever
// hopper runs; a rescan's at info. A summary of each interval is logged at
// notice, and the counts are exported (metrics.go).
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
	// pace is the least gap between the starts of two flush requests. A
	// flush returns only once beamline's zone purge has, a few hundred
	// milliseconds, so in practice that, not pace, sets the rate: about two
	// a second, some 150,000 a day.
	pace = 200 * time.Millisecond
	// verdictQueue bounds the rescans' flushes waiting to be sent, about
	// nine hours of them; labelQueue the reviews', which are far fewer.
	verdictQueue = 1 << 16
	labelQueue   = 1 << 14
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
	// warnings are, as on FreeBSD, where Info is not logged at all.
	levelNotice = slog.LevelInfo + 2
	// whyLabel is a Change's Why for a review; anything else is a rescan's.
	whyLabel = "label"
)

// flush is one queued request: the locator query, and what changed, for the log.
type flush struct {
	queued   time.Time
	locator  string // encoded locator query: sha256=… or purl=…
	why      string // label or verdict (store.Change)
	from, to string
}

// Client queues flushes and sends them to one beamline deployment.
type Client struct {
	base     string // origin and any path prefix, without a trailing slash
	token    string
	http     *http.Client
	labels   chan flush // reviews, always sent first
	verdicts chan flush // rescans

	// mu guards pending, dropped and interval.
	pending  map[string]bool  // why and locator queued and not yet taken, so a burst is sent once
	dropped  map[string]int64 // by why, since the process started, for the warning's pace
	interval counts           // since the last summary
	mu       sync.Mutex
}

// counts is what the client did over one summary interval, by why where it
// matters which kind of change it was.
type counts struct {
	queued  map[string]int64 // label, verdict
	flushed map[string]int64 // sent and acknowledged
	failed  map[string]int64 // given up on after attempts
	dropped map[string]int64 // turned away by a full queue
	evicted int64            // cached answers beamline reported dropping
	slowest time.Duration    // longest flush, retries included
	waited  time.Duration    // longest a flush sent this interval waited in its queue
}

func newCounts() counts {
	return counts{queued: map[string]int64{}, flushed: map[string]int64{}, failed: map[string]int64{}, dropped: map[string]int64{}}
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
		labels:   make(chan flush, labelQueue),
		verdicts: make(chan flush, verdictQueue),
		pending:  map[string]bool{},
		interval: newCounts(),
		dropped:  map[string]int64{},
	}
	observeQueues(c.labels, c.verdicts)
	return c, nil
}

// Flush queues a flush of each file, by digest and by release, without
// blocking. It has the shape [store.Store.OnChange] takes.
func (c *Client) Flush(ctx context.Context, changes []store.Change) {
	now := time.Now()
	for _, ch := range changes {
		f := flush{why: ch.Why, from: ch.From, to: ch.To, queued: now}
		f.locator = url.Values{"sha256": {hex.EncodeToString(ch.SHA256)}}.Encode()
		c.enqueue(ctx, f)
		if ch.PURL != "" {
			f.locator = url.Values{"purl": {ch.PURL}}.Encode()
			c.enqueue(ctx, f)
		}
	}
}

func (c *Client) enqueue(ctx context.Context, f flush) {
	queue := c.verdicts
	if f.why == whyLabel {
		queue = c.labels
	}
	// A review of a file whose rescan is already queued is queued as well:
	// it must not wait behind the rescans.
	key := f.why + " " + f.locator
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending[key] {
		return
	}
	select {
	case queue <- f:
		c.pending[key] = true
		c.interval.queued[f.why]++
		recordQueued(ctx, f.why)
		slog.DebugContext(ctx, "beamline: flush queued", "locator", f.locator, "why", f.why, "from", f.from, "to", f.to)
	default:
		c.dropped[f.why]++
		c.interval.dropped[f.why]++
		recordFlush(ctx, f.locator, f.why, "dropped", -1)
		// Once, then at every thousandth of each kind: a full queue is a
		// backlog, and a line per drop would bury the log. The summary
		// counts them all.
		if n := c.dropped[f.why]; n == 1 || n%1000 == 0 {
			slog.WarnContext(ctx, "beamline: flush queue full; dropping flushes (their answers stay cached until they expire)",
				"locator", f.locator, "why", f.why, "from", f.from, "to", f.to,
				"dropped_total", n, "queue", cap(queue))
		}
	}
}

// Run sends queued flushes, reviews before rescans, starting one at most
// each pace, and logs a summary every summaryEvery, until ctx is done.
func (c *Client) Run(ctx context.Context) {
	slog.Log(ctx, levelNotice, "beamline: flushing changed answers", "beamline", c.base, "pace", pace,
		"label_queue", cap(c.labels), "verdict_queue", cap(c.verdicts))
	paced := time.NewTicker(pace)
	defer paced.Stop()
	summary := time.NewTicker(summaryEvery)
	defer summary.Stop()
	for {
		var f flush
		select {
		case f = <-c.labels:
		default:
			select {
			case <-ctx.Done():
				c.summarize(ctx)
				return
			case <-summary.C:
				c.summarize(ctx)
				continue
			case f = <-c.labels:
			case f = <-c.verdicts:
			}
		}
		// Taken off the queue before it is sent: a change that lands
		// while this flush is in flight is queued again, not lost.
		c.mu.Lock()
		delete(c.pending, f.why+" "+f.locator)
		c.mu.Unlock()
		c.send(ctx, f)
		select {
		case <-ctx.Done():
		case <-paced.C:
		}
	}
}

// summarize logs what the client did since the last summary, if anything,
// and starts the next interval.
func (c *Client) summarize(ctx context.Context) {
	c.mu.Lock()
	n := c.interval
	c.interval = newCounts()
	c.mu.Unlock()
	busy := false
	for _, m := range []map[string]int64{n.queued, n.flushed, n.failed, n.dropped} {
		for _, v := range m {
			busy = busy || v > 0
		}
	}
	if !busy {
		return
	}
	slog.Log(ctx, levelNotice, "beamline: flush summary", "interval", summaryEvery,
		"queued_label", n.queued[whyLabel], "flushed_label", n.flushed[whyLabel],
		"failed_label", n.failed[whyLabel], "dropped_label", n.dropped[whyLabel], "backlog_label", len(c.labels),
		"queued_verdict", n.queued["verdict"], "flushed_verdict", n.flushed["verdict"],
		"failed_verdict", n.failed["verdict"], "dropped_verdict", n.dropped["verdict"], "backlog_verdict", len(c.verdicts),
		"cached_answers_evicted", n.evicted,
		"slowest_ms", n.slowest.Milliseconds(), "longest_wait", n.waited.Round(time.Second))
}

// send flushes one locator, trying again when beamline or the way to it
// fails, and logs the outcome.
func (c *Client) send(ctx context.Context, f flush) {
	start := time.Now()
	waited := start.Sub(f.queued)
	level := slog.LevelInfo
	if f.why == whyLabel {
		level = levelNotice
	}
	wait := retryWait
	var err error
	for attempt := 1; attempt <= attempts; attempt++ {
		var (
			evicted int64
			retry   bool
		)
		evicted, retry, err = c.post(ctx, f.locator)
		if err == nil {
			took := time.Since(start)
			c.mu.Lock()
			c.interval.flushed[f.why]++
			c.interval.evicted += evicted
			c.interval.slowest = max(c.interval.slowest, took)
			c.interval.waited = max(c.interval.waited, waited)
			c.mu.Unlock()
			recordFlush(ctx, f.locator, f.why, "ok", evicted)
			slog.Log(ctx, level, "beamline: flushed", "locator", f.locator, "why", f.why, "from", f.from, "to", f.to,
				"cached_answers_evicted", evicted, "attempts", attempt, "ms", took.Milliseconds(),
				"waited", waited.Round(time.Millisecond))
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
	c.interval.failed[f.why]++
	c.mu.Unlock()
	recordFlush(ctx, f.locator, f.why, "error", -1)
	slog.WarnContext(ctx, "beamline: flush failed; the answer stays cached until it expires",
		"locator", f.locator, "why", f.why, "from", f.from, "to", f.to,
		"ms", time.Since(start).Milliseconds(), "waited", waited.Round(time.Millisecond), "error", err)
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
