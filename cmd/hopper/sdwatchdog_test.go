package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The watchdog pings systemd when the API's health route answers, with a
// token required and the retired routes in place, as load serves them.
func TestSDWatchdogPings(t *testing.T) {
	t.Chdir(t.TempDir()) // a full path here can outrun a socket address's limit
	const sock = "notify"
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck // test socket
	t.Setenv("NOTIFY_SOCKET", sock)
	t.Setenv("WATCHDOG_USEC", strconv.FormatInt((200*time.Millisecond).Microseconds(), 10))
	t.Setenv("WATCHDOG_PID", "")

	token, err := newTokenDigest(strings.Repeat("k", minTokenLen))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerRetired(mux)
	mux.HandleFunc("GET /_/health", func(http.ResponseWriter, *http.Request) {})
	srv := httptest.NewServer(authMiddleware(token, agentMiddleware(mux)))
	defer srv.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go runSDWatchdog(ctx, strings.TrimPrefix(srv.URL, "http://"))

	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("no watchdog ping: %v", err)
	}
	if got := string(buf[:n]); got != "WATCHDOG=1" {
		t.Errorf("ping = %q, want WATCHDOG=1", got)
	}
}
