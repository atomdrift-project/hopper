package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The queue's strings come from collected files: none may place a download
// outside its queue's directory.
func TestCmdTriage(t *testing.T) {
	sha := strings.Repeat("a", 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/triage/bad":
			_, _ = fmt.Fprintf(w, `{"samples":[{"sha256":%q,"ecosystem":"../..","filename":"../../escape"}]}`, sha) //nolint:errcheck // test server
		case "/v1/files/" + sha:
			_, _ = fmt.Fprint(w, "bytes") //nolint:errcheck // test server
		default:
			_, _ = fmt.Fprint(w, `{"samples":[]}`) //nolint:errcheck // test server
		}
	}))
	defer srv.Close()
	root := t.TempDir()
	out := filepath.Join(root, "out")
	withArgs([]string{"hopper", "triage", "-url", srv.URL, "-out", out}, func() {
		if err := cmdTriage(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
	got, err := os.ReadFile(filepath.Join(out, "bad", "unknown", "escape"))
	if err != nil || string(got) != "bytes" {
		t.Fatalf("download %q, %v", got, err)
	}

	// A server that cannot answer leaves those files where they are.
	srv.Close()
	withArgs([]string{"hopper", "triage", "-url", srv.URL, "-out", out}, func() {
		if err := cmdTriage(t.Context()); err == nil {
			t.Error("no error from a closed server")
		}
	})
	if _, err := os.Stat(filepath.Join(out, "bad", "unknown", "escape")); err != nil {
		t.Errorf("the last run's file is gone: %v", err)
	}
}
