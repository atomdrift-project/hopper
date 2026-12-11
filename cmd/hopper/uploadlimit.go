package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/atomdrift-project/hopper"
)

// urlDailyCap is how many new files hopper takes in one UTC day from one
// fetched URL, counted by host and path (urlKey). A URL that serves an
// artifact serves the same bytes, or a new release now and then. One that
// serves different bytes on every fetch is a page with a nonce, an error page
// or a sign-in wall, and every fetch of it would be another sample. The
// Dropbox loop of 2026-12-11 sent 170,000 copies of one share link's error
// page in a day. In the two weeks before it, no URL outside such pages passed
// 8 a day.
const urlDailyCap = 8

// maxURLKey bounds a urlKey, so no upload can make the count's key large. A
// loop that grows the path still lands on one key.
const maxURLKey = 512

// urlLimiter counts the new files hopper took today from each fetched URL.
// It holds one day of keys, and a restart forgets them: the cap is a
// backstop against a runaway producer, not an accounting. The check and the
// count are separate steps, so concurrent uploads of one URL can pass the cap
// by as many as are in flight at once.
type urlLimiter struct {
	day   time.Time      // the UTC day taken counts
	taken map[string]int // urlKey → new files taken on day
	mu    sync.Mutex
}

// full reports whether key has had urlDailyCap new files today.
func (l *urlLimiter) full(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll(now)
	return l.taken[key] >= urlDailyCap
}

// take counts a new file from key today.
func (l *urlLimiter) take(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll(now)
	l.taken[key]++
}

// roll starts the counts over when now is on a later UTC day than they count.
func (l *urlLimiter) roll(now time.Time) {
	if day := now.UTC().Truncate(24 * time.Hour); l.taken == nil || !day.Equal(l.day) {
		l.day, l.taken = day, map[string]int{}
	}
}

// urlKey is what urlDailyCap counts the fetched URL raw by: its host,
// lowercased, and path, without the query or fragment, which a loop rewrites
// on every pass (the Dropbox loop appended to the query).
func urlKey(raw string) string {
	key := raw
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		key = strings.ToLower(u.Host) + u.EscapedPath()
	} else {
		key, _, _ = strings.Cut(key, "?")
		key, _, _ = strings.Cut(key, "#")
	}
	if len(key) > maxURLKey {
		key = key[:maxURLKey]
	}
	return key
}

// refuseOverURLLimit answers an upload of a file fetched from a URL that has
// given hopper urlDailyCap new files today, before a byte of its body is read,
// so a refused upload costs no disk. It returns the URL's key, "" for an
// upload that names no URL, and whether it refused. The refusal is a 409, not
// a 429: a producer retries a 429, and a retry would be refused the same way
// until the day ends.
func (s *apiServer) refuseOverURLLimit(w http.ResponseWriter, r *http.Request, prov *hopper.Sidecar) (string, bool) {
	if prov == nil || prov.Fetch.URL == "" {
		return "", false
	}
	key := urlKey(prov.Fetch.URL)
	if !s.fetchedURLs.full(key, time.Now()) {
		return key, false
	}
	slog.InfoContext(r.Context(), "upload refused: fetched URL over its daily limit",
		"url_key", key, "limit", urlDailyCap, "sha256", prov.Artifact.SHA256,
		"collector", prov.Fetch.Collector, "uploader", uploaderOf(r), "remote", r.RemoteAddr)
	v1Error(w, http.StatusConflict, "url_daily_limit",
		fmt.Sprintf("The URL this file was fetched from has given hopper %d new files today.", urlDailyCap),
		"limit", urlDailyCap)
	return key, true
}
