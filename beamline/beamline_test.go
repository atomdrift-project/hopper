package beamline

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

// fake is a beamline that records each flush and answers it with the next
// status in statuses (200 once they run out).
type fake struct {
	mu       sync.Mutex
	got      []string // query strings, in arrival order
	auth     []string
	statuses []int
	hits     chan struct{}
}

func newFake(t *testing.T, statuses ...int) (*fake, *httptest.Server) {
	t.Helper()
	f := &fake{statuses: statuses, hits: make(chan struct{}, 16)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/flush" {
			t.Errorf("%s %s, want POST /v1/flush", r.Method, r.URL.Path)
		}
		f.mu.Lock()
		f.got = append(f.got, r.URL.RawQuery)
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		status := http.StatusOK
		if len(f.statuses) > 0 {
			status, f.statuses = f.statuses[0], f.statuses[1:]
		}
		f.mu.Unlock()
		w.WriteHeader(status)
		body := `{"error":"nope"}`
		if status == http.StatusOK {
			body = `{"status":"flushed","keys_examined":42,"keys_dropped":3}`
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Error(err)
		}
		f.hits <- struct{}{}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

// run sends c's queue until want requests have reached f and settled flushes
// have been counted, then stops c and returns the counts of its interval.
func run(t *testing.T, c *Client, f *fake, want, settled int64) counts {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()
	for range want {
		select {
		case <-f.hits:
		case <-time.After(10 * time.Second):
			t.Fatalf("beamline saw %d of %d flushes", len(f.got), want)
		}
	}
	// Let the last answer be counted before stopping.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		c.mu.Lock()
		n := c.interval.flushed + c.interval.failed
		c.mu.Unlock()
		if n >= settled {
			break
		}
	}
	c.mu.Lock()
	n := c.interval
	c.mu.Unlock()
	cancel()
	<-done
	return n
}

func TestFlushByDigestAndRelease(t *testing.T) {
	f, srv := newFake(t)
	c, err := New(srv.URL+"/", "secret")
	if err != nil {
		t.Fatal(err)
	}
	change := store.Change{SHA256: []byte{0xab, 0xcd}, PURL: "pkg:npm/%40oh-my-pi/snapcompact@19.4.1", Why: "verdict"}
	// The same change twice before anything is sent is flushed once.
	c.Flush(t.Context(), []store.Change{change})
	c.Flush(t.Context(), []store.Change{change, {SHA256: []byte{0x01}, Why: "label"}})

	n := run(t, c, f, 3, 3)
	want := []string{"sha256=abcd", "purl=pkg%3Anpm%2F%2540oh-my-pi%2Fsnapcompact%4019.4.1", "sha256=01"}
	if !slices.Equal(f.got, want) {
		t.Errorf("flushed %q, want %q", f.got, want)
	}
	for _, a := range f.auth {
		if a != "Bearer secret" {
			t.Errorf("Authorization %q", a)
		}
	}
	if n.queued["verdict"] != 2 || n.queued["label"] != 1 || n.flushed != 3 || n.evicted != 9 || n.failed != 0 {
		t.Errorf("counts %+v", n)
	}
}

func TestFlushRetriesWhatBeamlineFailed(t *testing.T) {
	f, srv := newFake(t, http.StatusBadGateway)
	c, err := New(srv.URL, "secret")
	if err != nil {
		t.Fatal(err)
	}
	c.Flush(t.Context(), []store.Change{{SHA256: []byte{0x01}, Why: "label"}})
	if n := run(t, c, f, 2, 1); n.flushed != 1 || n.failed != 0 {
		t.Errorf("counts %+v, want one flush after a retry", n)
	}
}

func TestFlushDoesNotRetryARefusal(t *testing.T) {
	f, srv := newFake(t, http.StatusUnauthorized, http.StatusUnauthorized)
	c, err := New(srv.URL, "wrong")
	if err != nil {
		t.Fatal(err)
	}
	c.Flush(t.Context(), []store.Change{{SHA256: []byte{0x01}, Why: "label"}})
	n := run(t, c, f, 1, 1)
	if len(f.got) != 1 || n.failed != 1 || n.flushed != 0 {
		t.Errorf("%d requests, counts %+v; want one refused flush", len(f.got), n)
	}
}

func TestFullQueueDrops(t *testing.T) {
	c, err := New("https://beamline.example", "secret")
	if err != nil {
		t.Fatal(err)
	}
	c.queue = make(chan string, 1)
	c.Flush(t.Context(), []store.Change{{SHA256: []byte{0x01}, Why: "label"}, {SHA256: []byte{0x02}, Why: "label"}})
	if c.interval.queued["label"] != 1 || c.interval.dropped != 1 || len(c.queue) != 1 {
		t.Errorf("counts %+v, queue %d; want one queued and one dropped", c.interval, len(c.queue))
	}
}

func TestNewRefusesWhatCannotFlush(t *testing.T) {
	for _, tc := range []struct{ base, token string }{
		{"beamline.example", "t"},
		{"ftp://beamline.example", "t"},
		{"https://user:pw@beamline.example", "t"},
		{"https://beamline.example?x=1", "t"},
		{"https://beamline.example", ""},
	} {
		if _, err := New(tc.base, tc.token); err == nil {
			t.Errorf("New(%q, %q) accepted", tc.base, tc.token)
		}
	}
}
