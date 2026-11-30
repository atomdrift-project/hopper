package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestProcMemoryBytesSelf(t *testing.T) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("no /proc on this platform")
	}
	got, err := procMemoryBytes(os.Getpid())
	if err != nil {
		t.Fatalf("procMemoryBytes(self) = %v", err)
	}
	// A running Go test binary has at least a few hundred kB resident and
	// well under a terabyte; anything outside that means the kB parse or the
	// field selection is wrong (e.g. reading VmSize or dropping the unit).
	if got < 100<<10 || got > 1<<40 {
		t.Fatalf("procMemoryBytes(self) = %d bytes, implausible for a test binary", got)
	}
}

func TestProcMemoryBytesNoSuchPID(t *testing.T) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("no /proc on this platform")
	}
	// PID 0 never has a /proc entry.
	if _, err := procMemoryBytes(0); err == nil {
		t.Fatal("procMemoryBytes(0) succeeded, want error")
	}
}

// A crash-looping worker opens a fresh litmus-*.log every spawn and nothing
// else reclaims them, so the sweep is the only bound on the state directory.
// It must drop aged-out logs, spare recent ones (an active worker's log is
// always recent), and leave unrelated files alone.
func TestSweepStaleLitmusLogs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	past := time.Now().Add(-2 * litmusLogMaxAge)

	write := func(name string, aged bool) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if aged {
			if err := os.Chtimes(path, past, past); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}

	stale := write("litmus-123.log", true)
	fresh := write("litmus-456.log", false)
	foreign := write("scan-789.log", true)
	wrongSuffix := write("litmus-789.txt", true)

	sweepStaleLitmusLogs(dir)

	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale litmus log was not removed: err=%v", err)
	}
	for _, keep := range []string{fresh, foreign, wrongSuffix} {
		if _, err := os.Stat(keep); err != nil {
			t.Errorf("%s was removed: err=%v", filepath.Base(keep), err)
		}
	}
}

// The spawn path creates the log directory first, so an unreadable one is
// abnormal — but it is still only worth a warning, never a failed spawn.
func TestSweepStaleLitmusLogsMissingDir(t *testing.T) {
	t.Parallel()
	sweepStaleLitmusLogs(filepath.Join(t.TempDir(), "absent"))
}

// TestWorkerArgsPostdoc pins the local worker to postdoc's compatible worker
// interface. The LLM endpoint is supplied through SCAN_LLM; postdoc does not
// accept Scan's removed --interpret flag.
func TestWorkerArgsPostdoc(t *testing.T) {
	t.Parallel()

	has := slices.Contains[[]string, string]

	configured := newLitmusServer(litmusConfig{
		HopperURL: "http://127.0.0.1:8081",
		LLMURL:    "http://10.9.8.149:8000/v1",
	})
	args := configured.workerArgs()
	if len(args) == 0 || args[0] != "worker" {
		t.Errorf("worker command missing from argv: %v", args)
	}
	if has(args, "--interpret") {
		t.Errorf("postdoc worker must not receive removed --interpret flag, got %v", args)
	}

	off := newLitmusServer(litmusConfig{HopperURL: "http://127.0.0.1:8081"})
	if args := off.workerArgs(); has(args, "--interpret") {
		t.Errorf("postdoc worker must not receive --interpret, got %v", args)
	}
	if args := off.workerArgs(); has(args, "--no-update") {
		t.Errorf("postdoc worker must renew rules unless asked not to, got %v", args)
	}
	if off.feed != defaultRulesFeed {
		t.Errorf("feed = %q, want %q", off.feed, defaultRulesFeed)
	}

	offline := newLitmusServer(litmusConfig{HopperURL: "http://127.0.0.1:8081", Feed: "oss", NoUpdate: true})
	if args := offline.workerArgs(); !has(args, "--no-update") {
		t.Errorf("NoUpdate must pass --no-update, got %v", args)
	}
}
