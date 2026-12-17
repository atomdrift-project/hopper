package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A sha the master has never catalogued reports not_found, which counts as a
// failure so a scripted run stops instead of reporting success over a typo.
func TestCmdMvUnknownSHAFails(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	_, url := mvTestServer(t, root)

	withArgs([]string{"hopper", "mv", "-description", "test", "-url", url, "-target", "bad", strings.Repeat("c", 64)}, func() {
		if err := cmdMv(ctx); err == nil {
			t.Fatal("expected an error for an unknown sha256")
		}
	})
}

func TestCmdMvArgValidation(t *testing.T) {
	ctx := t.Context()
	sha := strings.Repeat("a", 64)

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "missing target", args: []string{"hopper", "mv", "-description", "x", sha}},
		{name: "unknown target", args: []string{"hopper", "mv", "-target", "hostile", "-description", "x", sha}},
		{name: "no sha", args: []string{"hopper", "mv", "-target", "bad", "-description", "x"}},
		{name: "two shas", args: []string{"hopper", "mv", "-target", "bad", "-description", "x", sha, strings.Repeat("b", 64)}},
		{name: "not a sha", args: []string{"hopper", "mv", "-target", "bad", "-description", "x", "deadbeef"}},
		{name: "missing description", args: []string{"hopper", "mv", "-target", "bad", sha}},
		{name: "blank description", args: []string{"hopper", "mv", "-target", "dual-use", "-description", "  ", sha}},
		{name: "identity without description", args: []string{"hopper", "mv", "-target", "review", "-identity", "x", sha}},
		{name: "long description", args: []string{"hopper", "mv", "-target", "bad", "-description", strings.Repeat("x", store.MaxDescription+1), sha}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The url is unroutable: each case must fail before any request.
			withArgs(append(tc.args[:2:2], append([]string{"-url", "http://127.0.0.1:1/"}, tc.args[2:]...)...), func() {
				if err := cmdMv(ctx); err == nil {
					t.Fatal("expected an error")
				}
			})
		})
	}
}

// Reviewed classifications preserve provenance and accept retries. The legacy
// CLI and API spelling writes inconclusive rather than a new purgatory row.
func TestCmdMvReviewedPools(t *testing.T) {
	for _, target := range []string{"inconclusive", "dual-use", "purgatory"} {
		t.Run(target, func(t *testing.T) { testCmdMvReviewedPool(t, target) })
	}
}

// mvTestServer stands up the one route cmdMv talks to, backed by a disposable
// verdict store and data root, and returns its base URL.
func mvTestServer(t *testing.T, root string) (st *store.Store, url string) {
	t.Helper()
	st, url, _ = mvTestServerPool(t, root)
	return st, url
}

// mvTestServerPool is mvTestServer that also returns the store's pool.
func mvTestServerPool(t *testing.T, root string) (st *store.Store, url string, pool *pgxpool.Pool) {
	t.Helper()
	api, st, pool := verdictAPI(t)
	api.dataRoot = root
	api.ready.Store(true)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/triage/rulings", api.handleTriage)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return st, srv.URL, pool
}

// writeMvSample lays content down at rel under root and catalogues it with label.
func writeMvSample(t *testing.T, st *store.Store, root, rel, label, content string) string {
	t.Helper()
	abs := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(abs, []byte(content), 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}
	sha := testSHA256([]byte(content))
	if _, err := st.Ingest(t.Context(), []store.Arrival{{
		SHA256: digestOf(sha), Size: int64(len(content)), Path: rel, Source: "test", Label: label, LabelSource: "test",
	}}, store.QueueNew); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	return sha
}

// mvFile is a catalogued file's label and newest path.
type mvFile struct{ Label, Path string }

func mvSample(t *testing.T, st *store.Store, sha string) mvFile {
	t.Helper()
	l, err := st.LabelOf(t.Context(), digestOf(sha))
	if err != nil {
		t.Fatalf("LabelOf: %v", err)
	}
	f := mvFile{Label: l.Label}
	if len(l.Paths) > 0 {
		f.Path = l.Paths[0]
	}
	return f
}

// The point of -target=good|bad is the operator-correction placement: the
// sample lands in a bucket that records the label it was rescued from, which
// is what makes a relabel auditable after the fact. A ruling with the same
// spelling would put it in the promoter tree instead, so this pins which of
// the two cmdMv sends.
func TestCmdMvVerdictMovesAndRelabels(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	st, url := mvTestServer(t, root)

	sha := writeMvSample(t, st, root, filepath.Join("good", "sample.js"), "good", "payload")

	withArgs([]string{"hopper", "mv", "-description", "test", "-url", url, "-target", "bad", sha}, func() {
		if err := cmdMv(ctx); err != nil {
			t.Fatalf("cmdMv: %v", err)
		}
	})

	wantRel := filepath.Join("bad", "mislabeled-good", "sample.js")
	if _, err := os.Stat(filepath.Join(root, wantRel)); err != nil {
		t.Fatalf("expected moved file at %s: %v", wantRel, err)
	}
	if _, err := os.Stat(filepath.Join(root, "good", "sample.js")); !os.IsNotExist(err) {
		t.Fatalf("old path should be gone, stat err = %v", err)
	}
	samp := mvSample(t, st, sha)
	if samp.Label != "bad" || samp.Path != wantRel {
		t.Fatalf("row not updated: label=%q path=%q", samp.Label, samp.Path)
	}
}

// sighted/pending/review are the other flow: they ride triageVerdict.Ruling
// and land in the pool tree with the source subpath preserved.
func TestCmdMvRulingUsesPoolTree(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	st, url := mvTestServer(t, root)

	sha := writeMvSample(t, st, root, filepath.Join("bad", "foraged", "npm", "pkg.tgz"), "bad", "sighted-bytes")

	withArgs([]string{"hopper", "mv", "-description", "test", "-url", url, "-target", "sighted", sha}, func() {
		if err := cmdMv(ctx); err != nil {
			t.Fatalf("cmdMv: %v", err)
		}
	})

	wantRel := filepath.Join("sighted", "foraged", "npm", "pkg.tgz")
	if _, err := os.Stat(filepath.Join(root, wantRel)); err != nil {
		t.Fatalf("expected moved file at %s: %v", wantRel, err)
	}
	samp := mvSample(t, st, sha)
	if samp.Label != "sighted" || samp.Path != wantRel {
		t.Fatalf("row not updated: label=%q path=%q", samp.Label, samp.Path)
	}
}

func TestCmdMvDryRunDoesNotMove(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	st, url := mvTestServer(t, root)

	oldRel := filepath.Join("good", "keep.bin")
	sha := writeMvSample(t, st, root, oldRel, "good", "dry-run-bytes")

	withArgs([]string{"hopper", "mv", "-description", "test", "-url", url, "-target", "bad", "-dry-run", sha}, func() {
		if err := cmdMv(ctx); err != nil {
			t.Fatalf("cmdMv: %v", err)
		}
	})

	if _, err := os.Stat(filepath.Join(root, oldRel)); err != nil {
		t.Fatalf("dry run must not move the file: %v", err)
	}
	samp := mvSample(t, st, sha)
	if samp.Label != "good" {
		t.Fatalf("dry run must not flip the label, got %q", samp.Label)
	}
}

func testCmdMvReviewedPool(t *testing.T, target string) {
	t.Helper()
	ctx := t.Context()
	root := t.TempDir()
	st, url := mvTestServer(t, root)

	oldRel := filepath.Join("good", "datasets", "PE", "dual-use.exe")
	sha := writeMvSample(t, st, root, oldRel, "good", "greyware-bytes")

	withArgs([]string{"hopper", "mv", "-description", "test", "-url", url, "-target", target, "-dry-run", sha}, func() {
		if err := cmdMv(ctx); err != nil {
			t.Fatalf("cmdMv preview: %v", err)
		}
	})
	before := mvSample(t, st, sha)
	if before.Label != "good" || before.Path != oldRel {
		t.Fatalf("preview changed sample: %+v, %v", before, nil)
	}
	if _, err := os.Stat(filepath.Join(root, oldRel)); err != nil {
		t.Fatalf("preview disturbed source: %v", err)
	}
	withArgs([]string{"hopper", "mv", "-description", "test", "-url", url, "-target", target, sha}, func() {
		if err := cmdMv(ctx); err != nil {
			t.Fatalf("cmdMv: %v", err)
		}
	})

	wantLabel := hopper.CanonicalLabel(target)
	wantRel := filepath.Join(wantLabel, "datasets", "PE", "dual-use.exe")
	if _, err := os.Stat(filepath.Join(root, wantRel)); err != nil {
		t.Fatalf("expected moved file at %s: %v", wantRel, err)
	}
	if _, err := os.Stat(filepath.Join(root, oldRel)); !os.IsNotExist(err) {
		t.Fatalf("old path should be gone, stat err = %v", err)
	}
	samp := mvSample(t, st, sha)
	if samp.Label != wantLabel || samp.Path != wantRel {
		t.Fatalf("row not updated: label=%q path=%q", samp.Label, samp.Path)
	}

	// Idempotent: a re-submitted ruling is a noop, not a second move.
	withArgs([]string{"hopper", "mv", "-description", "test", "-url", url, "-target", target, sha}, func() {
		if err := cmdMv(ctx); err != nil {
			t.Fatalf("cmdMv re-run: %v", err)
		}
	})
	if _, err := os.Stat(filepath.Join(root, wantRel)); err != nil {
		t.Fatalf("re-run disturbed the parked file: %v", err)
	}
	// Older clients send the alias directly to the API, bypassing cmdMv.
	resp, err := postTriage(ctx, url, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Ruling: target}}})
	if err != nil || resp.Noop != 1 || resp.Failed != 0 {
		t.Fatalf("API retry: %+v, %v", resp, err)
	}
}

// Correcting a reviewed sample records the former label in its bucket.
func TestCmdMvPurgatoryRoundTrip(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	st, url := mvTestServer(t, root)

	sha := writeMvSample(t, st, root,
		filepath.Join("purgatory", "npm", "pkg.tgz"), "purgatory", "round-trip-bytes")

	withArgs([]string{"hopper", "mv", "-description", "test", "-url", url, "-target", "bad", sha}, func() {
		if err := cmdMv(ctx); err != nil {
			t.Fatalf("cmdMv: %v", err)
		}
	})

	wantRel := filepath.Join("bad", "mislabeled-inconclusive", "pkg.tgz")
	if _, err := os.Stat(filepath.Join(root, wantRel)); err != nil {
		t.Fatalf("expected moved file at %s: %v", wantRel, err)
	}
	samp := mvSample(t, st, sha)
	if samp.Label != "bad" {
		t.Fatalf("label = %q, want bad", samp.Label)
	}
}

func TestCmdMvBetweenReviewedPools(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	st, url := mvTestServer(t, root)
	sha := writeMvSample(t, st, root, "inconclusive/npm/pkg.tgz", "inconclusive", "reviewed-bytes")
	for _, target := range []string{"dual-use", "inconclusive", "sighted"} {
		withArgs([]string{"hopper", "mv", "-description", "test", "-url", url, "-target", target, sha}, func() {
			if err := cmdMv(ctx); err != nil {
				t.Fatal(err)
			}
		})
		wantPath := target + "/npm/pkg.tgz"
		if target == "sighted" {
			wantPath = "sighted/foraged/npm/pkg.tgz"
		}
		sample := mvSample(t, st, sha)
		if sample.Label != target || sample.Path != wantPath {
			t.Fatalf("move to %s: %+v", target, sample)
		}
	}
}

// A ruling's description is what readers get for the sample, ahead of the
// LLM's reading, until something else relabels it. A parking move needs none.
func TestCmdMvDescription(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	st, url, pool := mvTestServerPool(t, root)
	sha := writeMvSample(t, st, root, filepath.Join("good", "vendor.dll"), "good", "dropper-bytes")
	digest := digestOf(sha)
	if _, err := pool.Exec(ctx, `INSERT INTO verdicts (sample_id, formed_at, outcome, class, scanner_id, ruleset, summary)
		SELECT id, now(), 'ok', 'benign', 4, 'r1', '{"reason": "legitimate vendor file"}' FROM samples WHERE sha256 = $1`, digest); err != nil {
		t.Fatal(err)
	}
	describedAs := func(wantBy, want string) {
		t.Helper()
		s, err := st.Sample(ctx, digest)
		if err != nil {
			t.Fatal(err)
		}
		if s.DescribedBy != wantBy || s.Description != want {
			t.Fatalf("described by %q as %q, want %q as %q", s.DescribedBy, s.Description, wantBy, want)
		}
	}
	mv := func(args ...string) {
		t.Helper()
		withArgs(append([]string{"hopper", "mv", "-url", url}, args...), func() {
			if err := cmdMv(ctx); err != nil {
				t.Fatalf("cmdMv %v: %v", args, err)
			}
		})
	}
	describedAs(store.DescribedByLLM, "legitimate vendor file")
	reason := func(want string) {
		t.Helper()
		rec, err := hopper.LookupStore(ctx, st, sha, "", "")
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if rec.Reason != nil {
			got = *rec.Reason
		}
		if got != want {
			t.Fatalf("/v1/lookup reason %q, want %q", got, want)
		}
	}
	reason("")

	mv("-target", "bad", "-description", "dropper", "-dry-run", sha)
	describedAs(store.DescribedByLLM, "legitimate vendor file")

	mv("-target", "bad", "-description", "  dropper fetching a second stage  ", sha)
	describedAs(store.DescribedByRuling, "dropper fetching a second stage")

	// Repeating the ruling changes nothing on disk but corrects the text.
	mv("-target", "bad", "-identity", "vendor.dll", "-description", "dropper for a banking trojan", sha)
	describedAs(store.DescribedByRuling, "dropper for a banking trojan")
	reason("vendor.dll: dropper for a banking trojan")

	// A relabel by anything else leaves the description stale.
	if _, err := st.SetLabel(ctx, digest, store.Relabel{Label: "dual-use", Source: "cyclotron:dual-use"}); err != nil {
		t.Fatal(err)
	}
	describedAs(store.DescribedByLLM, "legitimate vendor file")
	reason("")
}

func TestCmdMvParkingNeedsNoDescription(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	st, url := mvTestServer(t, root)
	sha := writeMvSample(t, st, root, filepath.Join("unknown", "npm", "pkg.tgz"), "unknown", "parked-bytes")
	withArgs([]string{"hopper", "mv", "-url", url, "-target", "review", sha}, func() {
		if err := cmdMv(ctx); err != nil {
			t.Fatalf("cmdMv: %v", err)
		}
	})
	if s := mvSample(t, st, sha); !strings.HasPrefix(s.Path, "review/") {
		t.Fatalf("not parked: %+v", s)
	}
}
