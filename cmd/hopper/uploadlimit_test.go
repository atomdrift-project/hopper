package main

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

func TestURLKey(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ raw, want string }{
		{"https://www.dropbox.com/s/fzj752whr3ontsm/SSLLibrary.dll?dl=1", "www.dropbox.com/s/fzj752whr3ontsm/SSLLibrary.dll"},
		// The loop's URLs: the query grows on every pass, the key does not.
		{"https://www.dropbox.com/s/fzj752whr3ontsm/SSLLibrary.dll?dl=1%EF%BF%BD%01%01:J%EF%BF%BD%02https://www.dropbox.com/s/x", "www.dropbox.com/s/fzj752whr3ontsm/SSLLibrary.dll"},
		{"HTTPS://Example.COM/a/B.zip#frag", "example.com/a/B.zip"},
		{"https://example.com:8443/x", "example.com:8443/x"},
		{"scp://192.0.2.7/bin/dhpcd", "192.0.2.7/bin/dhpcd"},
		{"not a url?q=1#f", "not a url"},
		{"https://example.com/" + strings.Repeat("a", 2*maxURLKey), ("example.com/" + strings.Repeat("a", 2*maxURLKey))[:maxURLKey]},
	} {
		if got := urlKey(tc.raw); got != tc.want {
			t.Errorf("urlKey(%.60q) = %.80q, want %.80q", tc.raw, got, tc.want)
		}
	}
}

func TestURLLimiter(t *testing.T) {
	t.Parallel()
	var l urlLimiter
	day := time.Date(2026, 12, 11, 23, 0, 0, 0, time.UTC)
	for i := range urlDailyCap {
		if l.full("a", day) {
			t.Fatalf("full after %d files, want %d", i, urlDailyCap)
		}
		l.take("a", day)
	}
	if !l.full("a", day) {
		t.Errorf("not full after %d files", urlDailyCap)
	}
	if l.full("b", day) {
		t.Error("another URL is full: the count is per URL")
	}
	if l.full("a", day.Add(2*time.Hour)) {
		t.Error("still full on the next UTC day")
	}
}

// fetchedSidecar is the provenance a scan sends with bytes it fetched from url.
func fetchedSidecar(file []byte, url string) *hopper.Sidecar {
	return &hopper.Sidecar{
		SchemaVersion: hopper.SidecarSchemaVersion,
		Artifact:      hopper.Artifact{Filename: "SSLLibrary.dll", SHA256: hexSum(file), SizeBytes: int64(len(file))},
		Fetch:         hopper.Fetch{Collector: "scan+grima", Category: "submitted", At: time.Now().UTC(), URL: url},
	}
}

// A file a scan fetched is a first scan, not one a person is waiting on; and
// one URL gives hopper at most urlDailyCap new files a day.
func TestUploadFetchedByScan(t *testing.T) {
	api, _, pool := verdictAPI(t)
	api.dataRoot = t.TempDir()
	upload := func(file []byte, url string) int {
		t.Helper()
		body, ct := multipartUpload(t, mustJSON(t, fetchedSidecar(file, url)), file, true)
		return postUpload(t, api, body, ct).Code
	}
	const base = "https://www.dropbox.com/s/fzj752whr3ontsm/SSLLibrary.dll"

	first := []byte("too much traffic, page 0")
	if code := upload(first, base+"?dl=1"); code != http.StatusOK {
		t.Fatalf("first upload: code %d", code)
	}
	var priority int16
	if err := pool.QueryRow(t.Context(), `SELECT q.priority
		FROM queue q JOIN samples s ON s.id = q.sample_id WHERE s.sha256 = $1`, digestOf(hexSum(first))).
		Scan(&priority); err != nil {
		t.Fatal(err)
	}
	if store.Priority(priority) != store.QueueNew {
		t.Errorf("queued at %d, want a first scan (%d): nobody is waiting on a page for it", priority, store.QueueNew)
	}

	for i := 1; i < urlDailyCap; i++ {
		if code := upload(fmt.Appendf(nil, "too much traffic, page %d", i), fmt.Sprintf("%s?dl=1%%EF%%BF%%BD%d", base, i)); code != http.StatusOK {
			t.Fatalf("upload %d of %d: code %d", i+1, urlDailyCap, code)
		}
	}
	if code := upload([]byte("one page too many"), base+"?dl=1:K"); code != http.StatusConflict {
		t.Errorf("upload past the daily limit: code %d, want %d", code, http.StatusConflict)
	}
	if code := upload([]byte("another link's file"), "https://www.dropbox.com/s/other/Setup.exe?dl=1"); code != http.StatusOK {
		t.Errorf("another URL: code %d, want %d", code, http.StatusOK)
	}
}
