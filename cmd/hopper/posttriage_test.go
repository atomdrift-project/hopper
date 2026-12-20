package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestRulingPlanPreservesSubpath pins the placement arithmetic on its own. Every
// tree a ruled sample can sit in — discovery, upload shard, and the three ruling
// destinations — must preserve the subpath, because a ruling is not final and a
// sample can re-enter from wherever the last one put it. A tree no root
// enumerates keeps its whole path below the pool root; only a single-component
// path falls back to the basename.
func TestRulingPlanPreservesSubpath(t *testing.T) {
	const sub = "npm/registry/socket/evil/evil-1.0.tgz"
	cases := []struct {
		name   string
		oldRel string
		ruling string
		want   string
	}{
		{"hot foraged promote", "incoming/bad/foraged/" + sub, "good", "good/foraged-promote/bad/foraged/" + sub},
		{"hot upload demote", "incoming/scan/sha/example.com/ab/cd/hash/" + sub, "bad", "bad/foraged-quarantine/scan/sha/example.com/ab/cd/hash/" + sub},
		{"discovery promote", "pending/foraged/" + sub, "good", "good/foraged-promote/" + sub},
		{"discovery demote", "pending/foraged/" + sub, "bad", "bad/foraged-quarantine/" + sub},
		{"review promote", "review/foraged/" + sub, "good", "good/foraged-promote/foraged/" + sub},
		{"legacy discovery promote", "unknown/foraged/" + sub, "good", "good/foraged-promote/" + sub},
		{"legacy upload shard", "unknown/uploads/ab/cd/evil-1.0.tgz", "good", "good/foraged-promote/ab/cd/evil-1.0.tgz"},
		{"sighted promote", "sighted/foraged/" + sub, "bad", "bad/foraged-quarantine/" + sub},
		{"legacy sighted promote", "sighted/foraged/" + sub, "bad", "bad/foraged-quarantine/" + sub},
		// Round trips out of a destination tree: these flattened to the basename
		// before the destinations were themselves source roots.
		{"quarantine acquit", "bad/foraged-quarantine/" + sub, "good", "good/foraged-promote/" + sub},
		{"promoted demote", "good/foraged-promote/" + sub, "bad", "bad/foraged-quarantine/" + sub},
		{"promoted to sighted", "good/foraged-promote/" + sub, "sighted", "sighted/foraged/" + sub},
		// bad/foraged/ must not shadow bad/foraged-quarantine/.
		{"bad discovery demote", "bad/foraged/" + sub, "sighted", "sighted/foraged/" + sub},
		// The mislabeled-<label>/ buckets triagePlan writes are trees no root
		// enumerates. They must keep everything below their pool root: with a
		// basename they piled flat into the bare reviewed pool root.
		{"legacy ruling", "bad/mislabeled-good/" + sub, "purgatory", "inconclusive/mislabeled-good/" + sub},
		{"mislabeled to inconclusive", "bad/mislabeled-good/" + sub, "inconclusive", "inconclusive/mislabeled-good/" + sub},
		{"mislabeled to dual-use", "bad/mislabeled-good/" + sub, "dual-use", "dual-use/mislabeled-good/" + sub},
		{"legacy pool to dual-use", "purgatory/" + sub, "dual-use", "dual-use/" + sub},
		{"inconclusive to dual-use", "inconclusive/" + sub, "dual-use", "dual-use/" + sub},
		{"dual-use to inconclusive", "dual-use/" + sub, "inconclusive", "inconclusive/" + sub},
		{"dual-use to good", "dual-use/" + sub, "good", "good/foraged-promote/" + sub},
		{"inconclusive to bad", "inconclusive/" + sub, "bad", "bad/foraged-quarantine/" + sub},
		{"inconclusive to unknown", "inconclusive/" + sub, "unknown", "pending/" + sub},
		{"quarantine to unknown", "bad/foraged-quarantine/" + sub, "unknown", "pending/" + sub},
		{"mislabeled to sighted", "good/mislabeled-bad/" + sub, "sighted", "sighted/foraged/mislabeled-bad/" + sub},
		{"mislabeled acquit", "bad/mislabeled-good/" + sub, "good", "good/foraged-promote/mislabeled-good/" + sub},
		// Any other unenumerated pool tree keeps its subpath the same way.
		{"unenumerated bad tree", "bad/cyclotron/" + sub, "inconclusive", "inconclusive/cyclotron/" + sub},
		{"unenumerated sighted tree", "sighted/aur/" + sub, "dual-use", "dual-use/aur/" + sub},
		{"unrooted", "misc/foraged-undetermined/" + sub, "good", "good/foraged-promote/foraged-undetermined/" + sub},
		// Only a single-component path has nothing below a root to preserve.
		{"single component", "evil-1.0.tgz", "inconclusive", "inconclusive/evil-1.0.tgz"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := rulingPlan(nil, tc.oldRel, tc.ruling)
			if !ok {
				t.Fatalf("rulingPlan(%q, %q) not ok", tc.oldRel, tc.ruling)
			}
			if got.newRel != tc.want {
				t.Errorf("newRel = %q, want %q", got.newRel, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name   string
		oldRel string
		ruling string
		want   string
	}{
		{"pending to review", "pending/foraged/" + sub, "review", "review/foraged/" + sub},
		{"review to pending", "review/foraged/" + sub, "pending", "pending/foraged/" + sub},
		{"incoming to review", "incoming/scan/sha/example.com/ab/cd/hash/pkg.tgz", "review", "review/scan/sha/example.com/ab/cd/hash/pkg.tgz"},
		{"legacy review not special", "unknown/foraged-review/" + sub, "review", "review/foraged-review/" + sub},
		{"pending to broken", "pending/scan/sha/github.com/1c/22/hash/v4.0.2.tar.gz", "broken", "review/broken/scan/sha/github.com/1c/22/hash/v4.0.2.tar.gz"},
		{"review to broken", "review/foraged/" + sub, "broken", "review/broken/foraged/" + sub},
		{"broken again does not nest", "review/broken/foraged/" + sub, "broken", "review/broken/foraged/" + sub},
		{"broken back to pending", "review/broken/foraged/" + sub, "pending", "pending/foraged/" + sub},
		{"broken back to review", "review/broken/foraged/" + sub, "review", "review/foraged/" + sub},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := rulingPlan(nil, tc.oldRel, tc.ruling)
			if !ok {
				t.Fatalf("rulingPlan(%q, %q) not ok", tc.oldRel, tc.ruling)
			}
			if got.newRel != tc.want {
				t.Errorf("newRel = %q, want %q", got.newRel, tc.want)
			}
			if got.label != "" {
				t.Errorf("label = %q, want path-only move", got.label)
			}
		})
	}
}

func repeat(b string) string {
	out := ""
	for len(out) < 64 {
		out += b
	}
	return out[:64]
}

func testSHA256(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func callTriage(t *testing.T, api *apiServer, req triageRequest) triageResponse {
	t.Helper()
	api.ready.Store(true)
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/triage/rulings", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	api.handleTriage(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp triageResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp
}

// A sample tree carries a forager capture record beside each sample; the
// re-scan passes --enable-sidecar so scan does not upload those records as
// samples, and omits it for an older scan that would refuse it (and already
// skips them).
func TestScanUploadArgsPassSidecarFlagOnlyWhenSupported(t *testing.T) {
	got := strings.Join(scanUploadArgs("http://h", "/d", true), " ")
	if want := "fs --hopper http://h --enable-sidecar /d"; got != want {
		t.Fatalf("supported: got %q, want %q", got, want)
	}
	got = strings.Join(scanUploadArgs("http://h", "/d", false), " ")
	if want := "fs --hopper http://h /d"; got != want {
		t.Fatalf("unsupported: got %q, want %q", got, want)
	}
}

// Support is read from the scan's own help, and a scan that cannot be run is
// an older build: the flag is never passed to a binary that did not list it.
func TestScanSupportsSidecarsReadsTheScanHelp(t *testing.T) {
	dir := t.TempDir()
	fake := func(name, help string) string {
		path := filepath.Join(dir, name)
		script := "#!/bin/sh\ncat <<'HELP'\n" + help + "\nHELP\n"
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ctx := context.Background()
	if !scanSupportsSidecars(ctx, fake("new", "      --enable-sidecar  Treat collector capture records")) {
		t.Fatal("a scan listing the flag must be given it")
	}
	if scanSupportsSidecars(ctx, fake("old", "      --registry-map <FILE>")) {
		t.Fatal("a scan not listing the flag must not be given it")
	}
	if scanSupportsSidecars(ctx, filepath.Join(dir, "missing")) {
		t.Fatal("an unrunnable scan must be treated as an older build")
	}
}

func TestTriageStartingIsRetryable(t *testing.T) {
	for _, api := range []*apiServer{{}, {dataRoot: t.TempDir()}} {
		rec := httptest.NewRecorder()
		api.handleTriage(rec, httptest.NewRequest(http.MethodPost, "/v1/triage/rulings", strings.NewReader(`{"verdicts":[]}`)))
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("startup response = %d, headers=%v, body=%s", rec.Code, rec.Header(), rec.Body.String())
		}
	}
}

func TestTriageLongDestReservesSidecarSpace(t *testing.T) {
	api := &apiServer{dataRoot: t.TempDir()}
	for _, name := range []string{strings.Repeat("a", 250), strings.Repeat("\u754c", 80) + ".tgz"} {
		sha := strings.Repeat("b", 64)
		rel, err := api.disambiguateDest("sighted/"+name, sha, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(filepath.Base(rel))+len(hopper.ProvenanceSidecarSuffix)+13 > 255 {
			t.Fatalf("too long: %s", rel)
		}
		if !strings.Contains(rel, sha[:12]) {
			t.Fatalf("missing digest qualifier: %s", rel)
		}
		if strings.HasSuffix(name, ".tgz") && !strings.HasSuffix(rel, ".tgz") {
			t.Fatalf("extension lost: %s", rel)
		}
	}
}

// catalog seeds and reads the verdict store in the shape the triage tests
// check: a file's label, who gave it, and its newest location.
type catalog struct {
	t    *testing.T
	st   *store.Store
	pool *pgxpool.Pool
}

func newCatalog(t *testing.T) catalog {
	t.Helper()
	_, st, pool := verdictAPI(t)
	return catalog{t: t, st: st, pool: pool}
}

// walkAPI is a server over a disposable verdict store, for loadAll, and the
// catalog to read what the walk recorded.
func walkAPI(t *testing.T) (*apiServer, catalog) {
	t.Helper()
	api, st, pool := verdictAPI(t)
	return api, catalog{t: t, st: st, pool: pool}
}

func (c catalog) InsertSample(ctx context.Context, s *hopper.Sample) error {
	_, err := ingest(ctx, c.st, []*hopper.Sample{s}, store.QueueNew)
	return err
}

func (c catalog) SampleBySHA256(ctx context.Context, sha string) (*hopper.Sample, error) {
	got, err := c.st.Sample(ctx, digestOf(sha))
	if err != nil {
		return nil, err
	}
	s := &hopper.Sample{SHA256: sha, Label: got.Label, LabelSource: got.LabelSource, URL: got.URL}
	if got.Location != nil {
		s.Path, s.Source, s.Feed = got.Location.Path, got.Location.Source, got.Location.Feed
	}
	return s, nil
}

// verdicts counts the verdict rows stored for sha.
func (c catalog) verdicts(sha string) int {
	c.t.Helper()
	var n int
	if err := c.pool.QueryRow(c.t.Context(), `SELECT count(*) FROM verdicts v JOIN samples s ON s.id = v.sample_id WHERE s.sha256 = $1`,
		digestOf(sha)).Scan(&n); err != nil {
		c.t.Fatal(err)
	}
	return n
}

func (c catalog) CountByLabel(ctx context.Context) (map[string]int64, error) {
	rows, err := c.pool.Query(ctx, `SELECT label::text, count(*) FROM samples GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	counts := map[string]int64{}
	for rows.Next() {
		var (
			label string
			n     int64
		)
		if err := rows.Scan(&label, &n); err != nil {
			return nil, err
		}
		counts[label] = n
	}
	return counts, rows.Err()
}

func (c catalog) SamplesByLabel(ctx context.Context, label string, limit int) ([]*hopper.Sample, error) {
	rows, err := c.pool.Query(ctx, `SELECT encode(sha256, 'hex') FROM samples WHERE label = $1::label ORDER BY id LIMIT $2`, label, limit)
	if err != nil {
		return nil, err
	}
	shas, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := make([]*hopper.Sample, 0, len(shas))
	for _, sha := range shas {
		s, err := c.SampleBySHA256(ctx, sha)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// seedSamePathRuling stores a "bad" sample whose artifact (and provenance
// sidecar) already sits at its inconclusive destination.
func seedSamePathRuling(t *testing.T) (api *apiServer, sha, rel string, content []byte) {
	t.Helper()
	ctx := t.Context()
	root := t.TempDir()
	db := newCatalog(t)
	content = []byte("reviewed bytes")
	sha = testSHA256(content)
	rel = "inconclusive/example.bin"
	abs := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs+hopper.ProvenanceSidecarSuffix, []byte("provenance"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertSample(ctx, &hopper.Sample{SHA256: sha, Path: rel, Label: "bad", LabelSource: "old"}); err != nil {
		t.Fatal(err)
	}
	return &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker()}, sha, rel, content
}

// TestHandleTriageRulingCollision covers a ruling whose destination is already
// occupied — pool files are stored read-only, so without explicit handling the
// copy fails EACCES on every retry and the sample churns through triage
// forever. Identical bytes at the destination are adopted in place (source
// dropped); different bytes (forager re-fetched a same-named build) get a
// sha-suffixed slot beside the incumbent.
func TestHandleTriageRulingCollision(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)
	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker()}

	// write places content at rel, read-only like real pool files.
	write := func(rel string, content []byte) {
		t.Helper()
		abs := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(abs, content, 0o444); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	seed := func(sha, rel string, content []byte) {
		t.Helper()
		write(rel, content)
		if err := db.InsertSample(ctx, &hopper.Sample{
			SHA256: sha, Source: "test", Path: rel, Label: "bad", LabelSource: "harvest",
		}); err != nil {
			t.Fatalf("InsertSample: %v", err)
		}
	}
	shaOf := func(content []byte) string {
		sum := sha256.Sum256(content)
		return hex.EncodeToString(sum[:])
	}

	// Same bytes already at the destination: adopt in place.
	sameContent := []byte("identical bytes")
	sameSHA := shaOf(sameContent)
	oldRelA := filepath.Join("bad", "foraged", "npm", "same.tgz")
	destRelA := filepath.Join("good", "foraged-promote", "npm", "same.tgz")
	seed(sameSHA, oldRelA, sameContent)
	write(destRelA, sameContent)
	resp := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sameSHA, Ruling: "good"}}})
	if resp.Moved != 1 || resp.Failed != 0 {
		t.Fatalf("adopt: moved=%d failed=%d results=%+v", resp.Moved, resp.Failed, resp.Results)
	}
	if got := resp.Results[0].NewPath; got != destRelA {
		t.Fatalf("adopt: new path = %q, want %q", got, destRelA)
	}
	if _, err := os.Stat(filepath.Join(root, oldRelA)); !os.IsNotExist(err) {
		t.Fatalf("adopt: source should be gone, err=%v", err)
	}
	samp, err := db.SampleBySHA256(ctx, sameSHA)
	if err != nil {
		t.Fatalf("adopt: SampleBySHA256: %v", err)
	}
	if samp.Label != "good" || samp.Path != destRelA {
		t.Fatalf("adopt: row label=%q path=%q", samp.Label, samp.Path)
	}

	// Different bytes at the destination: sha-suffix this sample's basename.
	newContent := []byte("newer build")
	newSHA := shaOf(newContent)
	oldRelB := filepath.Join("bad", "foraged", "npm", "pkg.tgz")
	destRelB := filepath.Join("good", "foraged-promote", "npm", "pkg.tgz")
	seed(newSHA, oldRelB, newContent)
	write(destRelB, []byte("older build, different bytes"))
	resp = callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: newSHA, Ruling: "good"}}})
	if resp.Moved != 1 || resp.Failed != 0 {
		t.Fatalf("suffix: moved=%d failed=%d results=%+v", resp.Moved, resp.Failed, resp.Results)
	}
	wantRel := filepath.Join("good", "foraged-promote", "npm", "pkg."+newSHA[:12]+".tgz")
	if got := resp.Results[0].NewPath; got != wantRel {
		t.Fatalf("suffix: new path = %q, want %q", got, wantRel)
	}
	got, err := os.ReadFile(filepath.Join(root, wantRel))
	if err != nil || !bytes.Equal(got, newContent) {
		t.Fatalf("suffix: moved bytes wrong: err=%v content=%q", err, got)
	}
	if incumbent, err := os.ReadFile(filepath.Join(root, destRelB)); err != nil || bytes.Equal(incumbent, newContent) {
		t.Fatalf("suffix: incumbent clobbered: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(root, oldRelB)); !os.IsNotExist(err) {
		t.Fatalf("suffix: source should be gone, err=%v", err)
	}
}

func TestTriageMovesLegacyLongArtifact(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	db := newCatalog(t)
	content := []byte("long-named legacy content")
	sha := testSHA256(content)
	old := "incoming/forager/" + strings.Repeat("x", 250)
	if err := os.MkdirAll(filepath.Dir(filepath.Join(root, old)), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, old), content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertSample(ctx, &hopper.Sample{SHA256: sha, Path: old, Label: "unknown"}); err != nil {
		t.Fatal(err)
	}
	api := &apiServer{results: db.st, dataRoot: root, allowedDirs: []string{root}}
	res := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Ruling: "sighted"}}})
	if res.Moved != 1 || res.Failed != 0 {
		t.Fatalf("response = %+v", res)
	}
	sample, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, sample.Path))
	if err != nil || !bytes.Equal(got, content) || sample.Label != "sighted" {
		t.Fatalf("sample=%+v, content=%q, error=%v", sample, got, err)
	}
}

// An operator's verdict that agrees with a pool's label is a review all the
// same: the file stays put and the label becomes triage's, which lookups serve
// as reviewed. Confirming a review again, or an automated reviewer's label,
// changes nothing.
func TestHandleTriageVerdictConfirmsPoolLabel(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)

	content := []byte("labelled by a pool")
	sha := testSHA256(content)
	rel := filepath.Join("bad", "harvest", "need.exe")
	abs := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, content, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertSample(ctx, &hopper.Sample{
		SHA256: sha, Source: "harvest", Path: rel, Label: "bad", LabelSource: "harvest",
	}); err != nil {
		t.Fatal(err)
	}
	reviewedRel := filepath.Join("bad", "foraged-quarantine", "other.exe")
	reviewed := []byte("quarantined by promoter")
	if err := os.MkdirAll(filepath.Join(root, filepath.Dir(reviewedRel)), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, reviewedRel), reviewed, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertSample(ctx, &hopper.Sample{
		SHA256: testSHA256(reviewed), Source: "forager", Path: reviewedRel, Label: "bad", LabelSource: "promoter",
	}); err != nil {
		t.Fatal(err)
	}

	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker()}
	if resp := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{
		{SHA256: testSHA256(reviewed), Verdict: "bad"},
	}}); resp.Noop != 1 {
		t.Fatalf("confirming promoter's review = %+v, want a no-op", resp)
	}
	confirm := triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Verdict: "bad"}}}
	resp := callTriage(t, api, confirm)
	if resp.Moved != 1 || resp.Failed != 0 {
		t.Fatalf("confirmation = %+v", resp)
	}
	sample, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatal(err)
	}
	if sample.Label != "bad" || sample.LabelSource != "triage" || sample.Path != rel {
		t.Fatalf("label=%q source=%q path=%q, want bad by triage at %s",
			sample.Label, sample.LabelSource, sample.Path, rel)
	}
	if data, err := os.ReadFile(abs); err != nil || !bytes.Equal(data, content) {
		t.Fatalf("artifact changed: %q %v", data, err)
	}

	if again := callTriage(t, api, confirm); again.Noop != 1 || again.Moved != 0 {
		t.Fatalf("re-confirmation = %+v", again)
	}
}

func TestHandleTriageWorkflowMovePreservesCatalogState(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)

	sha := testSHA256([]byte("sample"))
	oldRel := filepath.Join("incoming", "unknown", "foraged", "javascript", "npmjs.org", "npm", "pkg", "pkg-1.0.0.tgz")
	newRel := filepath.Join("review", "unknown", "foraged", "javascript", "npmjs.org", "npm", "pkg", "pkg-1.0.0.tgz")
	oldAbs := filepath.Join(root, oldRel)
	if err := os.MkdirAll(filepath.Dir(oldAbs), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldAbs, []byte("sample"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertSample(ctx, &hopper.Sample{
		SHA256: sha, Source: "forager", Path: oldRel, Label: "unknown",
		LabelSource: "forager",
	}); err != nil {
		t.Fatal(err)
	}

	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker()}
	resp := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Ruling: "review"}}})
	if resp.Moved != 1 || resp.Failed != 0 || resp.Results[0].NewPath != newRel {
		t.Fatalf("workflow response = %+v", resp)
	}
	if _, err := os.Stat(filepath.Join(root, newRel)); err != nil {
		t.Fatalf("review file missing: %v", err)
	}
	if _, err := os.Stat(oldAbs); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("incoming file still present: %v", err)
	}

	sample, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatal(err)
	}
	if sample.Path != newRel || sample.Label != "unknown" || sample.LabelSource != "forager" ||
		sample.Source != "forager" {
		t.Fatalf("workflow move changed catalog state: %+v", sample)
	}

	again := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Ruling: "review"}}})
	if again.Noop != 1 || again.Moved != 0 {
		t.Fatalf("workflow retry = %+v", again)
	}
}

// TestHandleTriageAbsentBytes: on a partial mirror the DB row exists but the
// bytes don't. The verdict must be deferred — no move, no DB-only relabel
// (which the next full-corpus load walk would flip back by pool precedence).
func TestHandleTriageAbsentBytes(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)
	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker(), datasetIncomplete: true}

	sha := repeat("7")
	rel := filepath.Join("bad", "foraged", "npm", "gone", "gone-1.0.tgz")
	// DB row only — no file on disk.
	if err := db.InsertSample(ctx, &hopper.Sample{
		SHA256: sha, Source: "test", Path: rel, Label: "bad", LabelSource: "harvest",
	}); err != nil {
		t.Fatalf("InsertSample: %v", err)
	}

	resp := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Ruling: "sighted", Source: "sighted-backfill"}}})
	if resp.Absent != 1 || resp.Failed != 0 || resp.Moved != 0 {
		t.Fatalf("absent=%d failed=%d moved=%d, want 1/0/0: %+v", resp.Absent, resp.Failed, resp.Moved, resp.Results)
	}
	samp, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatalf("SampleBySHA256: %v", err)
	}
	if samp.Label != "bad" || samp.Path != rel {
		t.Fatalf("deferred row must be untouched: label=%q path=%q", samp.Label, samp.Path)
	}
}

func TestHandleTriageUnknownSHA(t *testing.T) {
	api, _, _ := verdictAPI(t)
	api.dataRoot = t.TempDir()
	sha := "ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"[:64]
	resp := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Verdict: "bad"}}})
	if resp.Results[0].Status != "not_found" {
		t.Fatalf("status = %q, want not_found", resp.Results[0].Status)
	}
}

// TestHandleIncomingLocationsFeed covers the drain feed's contract: only the
// hot pool, every row regardless of mtime, and a sort key the response actually
// carries. The mtime-less row is the regression guard — the feed used to drop
// those, which hid the majority of the hot pool from the only thing that
// drains it. Ordering by first_seen_at is asserted in the hopper package, where
// the column can be backdated; here every row is catalogued in the same instant.
func TestHandleIncomingLocationsFeed(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)
	mtime := time.Now().Add(-2 * time.Hour).UTC()
	for _, sample := range []*hopper.Sample{
		{SHA256: repeat("1"), Path: "incoming/forager/stamped.bin", Label: "unknown", Mtime: &mtime},
		{SHA256: repeat("2"), Path: "incoming/forager/nomtime.bin", Label: "unknown"},
		{SHA256: repeat("3"), Path: "pending/forager/cold.bin", Label: "unknown", Mtime: &mtime},
		// Classified rows stay out: hopper refuses a workflow move for them.
		{SHA256: repeat("4"), Path: "incoming/forager/labelled.bin", Label: "good", Mtime: &mtime},
	} {
		if err := db.InsertSample(ctx, sample); err != nil {
			t.Fatal(err)
		}
	}
	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker()}
	before := time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
	req := httptest.NewRequest(http.MethodGet, "/v1/storage/incoming?before="+before+"&limit=10", http.NoBody)
	rec := httptest.NewRecorder()
	api.handleIncomingLocations(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var response incomingLocationsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	byPath := make(map[string]incomingLocation, len(response.Locations))
	for _, loc := range response.Locations {
		byPath[loc.Path] = loc
	}
	if len(byPath) != 2 {
		t.Fatalf("locations = %+v, want the two incoming/ rows only", response.Locations)
	}
	stamped, ok := byPath["incoming/forager/stamped.bin"]
	if !ok {
		t.Fatalf("stamped row missing from %+v", response.Locations)
	}
	if stamped.Mtime == nil || !stamped.Mtime.Equal(mtime) {
		t.Errorf("stamped mtime = %v, want %v", stamped.Mtime, mtime)
	}
	nomtime, ok := byPath["incoming/forager/nomtime.bin"]
	if !ok {
		t.Fatalf("mtime-less row dropped from feed: %+v", response.Locations)
	}
	if nomtime.Mtime != nil {
		t.Errorf("nomtime mtime = %v, want omitted", nomtime.Mtime)
	}
	for path, loc := range byPath {
		if loc.FirstSeenAt.IsZero() {
			t.Errorf("%s: first_seen_at is zero; the drain has no sort key", path)
		}
	}
}

// An archive member has no file of its own to relocate: a ruling that carries
// a label changes the member's label alone, leaving the archive and its label
// where they were, and a workflow ruling, which only moves a file, is refused.
func TestHandleTriageRelabelsArchiveMember(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)
	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker()}

	archive := []byte("an archive in the bad pool")
	archiveSHA, archiveRel := testSHA256(archive), filepath.Join("bad", "harvest", "pkg.zip")
	if err := os.MkdirAll(filepath.Join(root, "bad", "harvest"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, archiveRel), archive, 0o640); err != nil {
		t.Fatal(err)
	}
	sha, pending := repeat("5"), repeat("6")
	for _, sample := range []*hopper.Sample{
		{SHA256: archiveSHA, Source: "harvest", Path: archiveRel, Label: "bad", LabelSource: "harvest"},
		{SHA256: sha, Source: "harvest", Path: archiveRel + "!!lib/util.py", Label: "bad", LabelSource: "harvest"},
		{SHA256: pending, Source: "harvest", Path: "unknown/pkg.zip!!setup.py", Label: "unknown", LabelSource: "harvest"},
	} {
		if err := db.InsertSample(ctx, sample); err != nil {
			t.Fatalf("InsertSample: %v", err)
		}
	}
	labelOf := func(sha string) (label, source string) {
		t.Helper()
		sample, err := db.SampleBySHA256(ctx, sha)
		if err != nil {
			t.Fatalf("SampleBySHA256: %v", err)
		}
		return sample.Label, sample.LabelSource
	}

	acquit := triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Verdict: "good"}}}
	preview := acquit
	preview.DryRun = true
	resp := callTriage(t, api, preview)
	if resp.Moved != 1 || resp.Failed != 0 || resp.Results[0].Status != "plan" {
		t.Fatalf("dry run = %+v, want one plan", resp)
	}
	if label, _ := labelOf(sha); label != "bad" {
		t.Fatalf("dry run changed the label to %q", label)
	}

	resp = callTriage(t, api, acquit)
	if resp.Moved != 1 || resp.Failed != 0 {
		t.Fatalf("acquittal = %+v, want one moved", resp)
	}
	if res := resp.Results[0]; res.Status != "moved" || res.OldPath != "" || res.NewPath != "" {
		t.Fatalf("result = %+v, want moved with no paths", res)
	}
	if label, source := labelOf(sha); label != "good" || source != "triage" {
		t.Fatalf("label=%q source=%q, want good by triage", label, source)
	}

	if again := callTriage(t, api, acquit); again.Noop != 1 || again.Moved != 0 {
		t.Fatalf("repeat = %+v, want a no-op", again)
	}

	resp = callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Ruling: "bad", Source: "cyclotron:bad"}}})
	if resp.Moved != 1 || resp.Failed != 0 {
		t.Fatalf("conviction = %+v, want one moved", resp)
	}
	if label, source := labelOf(sha); label != "bad" || source != "cyclotron:bad" {
		t.Fatalf("label=%q source=%q, want bad by cyclotron:bad", label, source)
	}

	resp = callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: pending, Ruling: "review"}}})
	if resp.Failed != 1 || resp.Results[0].Status != "not_found" {
		t.Fatalf("workflow ruling = %+v, want not_found", resp)
	}
	if label, _ := labelOf(pending); label != "unknown" {
		t.Fatalf("workflow ruling changed the label to %q", label)
	}

	if label, source := labelOf(archiveSHA); label != "bad" || source != "harvest" {
		t.Fatalf("archive label=%q source=%q, want it left bad by harvest", label, source)
	}
	if data, err := os.ReadFile(filepath.Join(root, archiveRel)); err != nil || !bytes.Equal(data, archive) {
		t.Fatalf("archive moved or changed: %q %v", data, err)
	}
}

func TestHandleTriageSamePathRuling(t *testing.T) {
	ctx := t.Context()
	api, sha, rel, content := seedSamePathRuling(t)
	db := catalog{t: t, st: api.results}
	abs := filepath.Join(api.dataRoot, rel)
	request := triageRequest{Verdicts: []triageVerdict{{SHA256: sha, OldPath: rel, Ruling: "inconclusive", Source: "csv-review"}}, DryRun: true}
	preview := callTriage(t, api, request)
	if preview.Results[0].Status != "plan" {
		t.Fatalf("preview: %+v", preview)
	}
	before, err := db.SampleBySHA256(ctx, sha)
	if err != nil || before.Label != "bad" {
		t.Fatalf("preview mutated sample: %+v %v", before, err)
	}
	request.DryRun = false
	result := callTriage(t, api, request)
	if result.Moved != 1 || result.Results[0].SourceRemoved || result.Results[0].BytesFreed != 0 {
		t.Fatalf("ruling: %+v", result)
	}
	after, err := db.SampleBySHA256(ctx, sha)
	if err != nil || after.Label != "inconclusive" || after.Path != rel {
		t.Fatalf("sample: %+v %v", after, err)
	}
	data, err := os.ReadFile(abs)
	if err != nil || !bytes.Equal(data, content) {
		t.Fatalf("artifact changed: %q %v", data, err)
	}
	data, err = os.ReadFile(abs + hopper.ProvenanceSidecarSuffix)
	if err != nil || string(data) != "provenance" {
		t.Fatalf("sidecar changed: %q %v", data, err)
	}
	again := callTriage(t, api, request)
	if again.Noop != 1 {
		t.Fatalf("retry: %+v", again)
	}
}

// TestHandleTriageRulings covers promoter's remote flow: each ruling preserves
// the source subpath into its pool tree and relabels, and re-running is
// idempotent.
func TestHandleTriageRulings(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)
	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker()}

	// seed writes an unknown candidate under unknown/foraged/<sub> and returns it.
	seed := func(sha, sub string) string {
		t.Helper()
		rel := filepath.Join("unknown", "foraged", sub)
		abs := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(abs, []byte(sub), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := db.InsertSample(ctx, &hopper.Sample{
			SHA256: sha, Source: "test", Path: rel, Label: "unknown", LabelSource: "forager",
		}); err != nil {
			t.Fatalf("InsertSample: %v", err)
		}
		return rel
	}

	cases := []struct {
		ruling   string
		sha      string
		source   string
		wantPath string
		wantLbl  string
		wantSrc  string
	}{
		// No source → default "promoter".
		{"good", testSHA256([]byte(filepath.Join("npm", "a.tgz"))), "", filepath.Join("good", "foraged-promote", "npm", "a.tgz"), "good", "promoter"},
		// Client source overrides the recorded label_source.
		{"bad", testSHA256([]byte(filepath.Join("npm", "b.tgz"))), "cyclotron:bad", filepath.Join("bad", "foraged-quarantine", "npm", "b.tgz"), "bad", "cyclotron:bad"},
	}
	for _, tc := range cases {
		sub := filepath.Join("npm", map[string]string{"good": "a.tgz", "bad": "b.tgz"}[tc.ruling])
		oldRel := seed(tc.sha, sub)
		resp := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: tc.sha, Ruling: tc.ruling, Source: tc.source}}})
		if resp.Moved != 1 || resp.Failed != 0 {
			t.Fatalf("%s: moved=%d failed=%d results=%+v", tc.ruling, resp.Moved, resp.Failed, resp.Results)
		}
		if got := resp.Results[0].NewPath; got != tc.wantPath {
			t.Fatalf("%s: new path = %q, want %q", tc.ruling, got, tc.wantPath)
		}
		if _, err := os.Stat(filepath.Join(root, tc.wantPath)); err != nil {
			t.Fatalf("%s: moved file missing: %v", tc.ruling, err)
		}
		if _, err := os.Stat(filepath.Join(root, oldRel)); !os.IsNotExist(err) {
			t.Fatalf("%s: source should be gone, err=%v", tc.ruling, err)
		}
		samp, err := db.SampleBySHA256(ctx, tc.sha)
		if err != nil {
			t.Fatalf("%s: SampleBySHA256: %v", tc.ruling, err)
		}
		if samp.Label != tc.wantLbl || samp.LabelSource != tc.wantSrc || samp.Path != tc.wantPath {
			t.Fatalf("%s: row label=%q source=%q path=%q", tc.ruling, samp.Label, samp.LabelSource, samp.Path)
		}
		// Idempotent re-run.
		again := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: tc.sha, Ruling: tc.ruling, Source: tc.source}}})
		if again.Noop != 1 || again.Moved != 0 {
			t.Fatalf("%s: re-run noop=%d moved=%d", tc.ruling, again.Noop, again.Moved)
		}
	}

	// A request with neither verdict nor ruling is an error.
	bad := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: repeat("4")}}})
	if bad.Failed != 1 {
		t.Fatalf("empty item: failed=%d results=%+v", bad.Failed, bad.Results)
	}
}

// The unknown ruling takes the label off a labelled sample and returns its
// file to pending/, where promoter triages it again; nobody is left recorded
// as having ruled on it.
func TestHandleTriageUnknownRulingUnlabels(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)
	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker()}
	sub := filepath.Join("npm", "devkit-17.2.8.tgz")
	rel := filepath.Join("inconclusive", sub)
	abs := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte(sub), 0o600); err != nil {
		t.Fatal(err)
	}
	sha := testSHA256([]byte(sub))
	if err := db.InsertSample(ctx, &hopper.Sample{
		SHA256: sha, Source: "test", Path: rel, Label: "inconclusive", LabelSource: "demote-unsighted",
	}); err != nil {
		t.Fatal(err)
	}
	resp := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Ruling: "unknown"}}})
	if resp.Moved != 1 || resp.Failed != 0 {
		t.Fatalf("moved=%d failed=%d results=%+v", resp.Moved, resp.Failed, resp.Results)
	}
	want := filepath.Join("pending", sub)
	if _, err := os.Stat(filepath.Join(root, want)); err != nil {
		t.Fatalf("moved file missing: %v", err)
	}
	samp, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatal(err)
	}
	if samp.Label != "unknown" || samp.LabelSource != "" || samp.Path != want {
		t.Fatalf("row label=%q source=%q path=%q", samp.Label, samp.LabelSource, samp.Path)
	}
	again := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Ruling: "unknown"}}})
	if again.Noop != 1 || again.Moved != 0 {
		t.Fatalf("re-run noop=%d moved=%d", again.Noop, again.Moved)
	}
}

func TestHandleTriageMovesAndFlips(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)

	// A file that lived in the bad/ pool but triage decided is actually benign.
	sha := testSHA256([]byte("hello"))
	oldRel := filepath.Join("bad", "foo.bin")
	oldAbs := filepath.Join(root, oldRel)
	if err := os.MkdirAll(filepath.Dir(oldAbs), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(oldAbs, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}
	// A stale litmus marker that should not survive the move.
	marker := filepath.Join(root, "bad", markerPrefix+"foo.bin"+markerBad)
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	if err := db.InsertSample(ctx, &hopper.Sample{
		SHA256: sha, Source: "test", Path: oldRel, Label: "bad", LabelSource: "test",
	}); err != nil {
		t.Fatalf("InsertSample: %v", err)
	}

	cache, err := openHashCache(ctx, filepath.Join(t.TempDir(), "hash.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer cache.close(ctx)
	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker(), hashes: cache}

	resp := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Verdict: "good"}}})
	if resp.Moved != 1 || resp.Failed != 0 {
		t.Fatalf("moved=%d failed=%d, results=%+v", resp.Moved, resp.Failed, resp.Results)
	}
	wantRel := filepath.Join("good", "mislabeled-bad", "foo.bin")
	// The walk will find the moved file already known and catalogued.
	if got, inserted, _ := cache.lookup(ctx, fileKey(mustStat(t, filepath.Join(root, wantRel)))); got != sha || !inserted {
		t.Errorf("hash cache at the new path = %q, inserted %v; want %s, inserted", got, inserted, sha)
	}
	if got := resp.Results[0].NewPath; got != wantRel {
		t.Fatalf("new path = %q, want %q", got, wantRel)
	}

	// Bytes moved to the corrected bucket; old path and marker are gone.
	if _, err := os.Stat(filepath.Join(root, wantRel)); err != nil {
		t.Fatalf("expected moved file: %v", err)
	}
	if _, err := os.Stat(oldAbs); !os.IsNotExist(err) {
		t.Fatalf("old path should be gone, stat err = %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("stale marker should be gone, stat err = %v", err)
	}

	// DB row reflects the new label and path.
	samp, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatalf("SampleBySHA256: %v", err)
	}
	if samp.Label != "good" || samp.LabelSource != "triage" || samp.Path != wantRel {
		t.Fatalf("row not updated: label=%q source=%q path=%q", samp.Label, samp.LabelSource, samp.Path)
	}

	// Re-running the same batch is a no-op, not a second move.
	resp2 := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Verdict: "good"}}})
	if resp2.Noop != 1 || resp2.Moved != 0 {
		t.Fatalf("re-run: noop=%d moved=%d", resp2.Noop, resp2.Moved)
	}
}

func TestHandleTriageDryRunDoesNotMove(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)

	sha := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	oldRel := filepath.Join("good", "bar.js")
	oldAbs := filepath.Join(root, oldRel)
	if err := os.MkdirAll(filepath.Dir(oldAbs), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(oldAbs, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := db.InsertSample(ctx, &hopper.Sample{
		SHA256: sha, Source: "test", Path: oldRel, Label: "good", LabelSource: "test",
	}); err != nil {
		t.Fatalf("InsertSample: %v", err)
	}

	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker()}
	resp := callTriage(t, api, triageRequest{DryRun: true, Verdicts: []triageVerdict{{SHA256: sha, Verdict: "bad"}}})
	if resp.Moved != 1 || resp.Results[0].Status != "plan" {
		t.Fatalf("dry-run status=%q moved=%d", resp.Results[0].Status, resp.Moved)
	}
	if _, err := os.Stat(oldAbs); err != nil {
		t.Fatalf("dry-run must not move the file: %v", err)
	}
	samp, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatalf("SampleBySHA256: %v", err)
	}
	if samp.Label != "good" {
		t.Fatalf("dry-run must not flip label, got %q", samp.Label)
	}
}

func TestTriageAbsentReconcilesOnlyAuthoritativeStorage(t *testing.T) {
	for _, kind := range []string{"missing", "partial mirror", "mount missing", "dry run"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			db := newCatalog(t)
			sha := testSHA256([]byte("gone"))
			if err := db.InsertSample(t.Context(), &hopper.Sample{SHA256: sha, Path: "incoming/forager/gone.tgz", Label: "unknown"}); err != nil {
				t.Fatal(err)
			}
			api := &apiServer{results: db.st, dataRoot: root, allowedDirs: []string{root}, datasetIncomplete: kind == "partial mirror"}
			if kind == "mount missing" {
				api.requiredMounts = []string{"pending"}
			}
			dry := kind == "dry run"
			res := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Ruling: "sighted"}}, DryRun: dry})
			if res.Absent != 1 {
				t.Fatalf("response = %+v", res)
			}
			sample, err := db.SampleBySHA256(t.Context(), sha)
			if err != nil {
				t.Fatal(err)
			}
			// Only bytes authoritatively gone lose their location.
			if (sample.Path == "") != (kind == "missing") {
				t.Fatalf("path=%q", sample.Path)
			}
		})
	}
}

// TestHandleTriageSameLabelKeepsAttribution: relocating a sample that is
// already classified must not rewrite who classified it. draino evicts finished
// samples off the hot pool by echoing their own label back as a ruling, so
// without this every such move would restamp label_source to "promoter" and
// erase the real judge — cyclotron, an operator, a backfill.
func TestHandleTriageSameLabelKeepsAttribution(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)

	sha := testSHA256([]byte("already judged"))
	oldRel := filepath.Join("incoming", "forager", "npm", "pkg-1.0.0.tgz")
	oldAbs := filepath.Join(root, oldRel)
	if err := os.MkdirAll(filepath.Dir(oldAbs), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldAbs, []byte("already judged"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertSample(ctx, &hopper.Sample{
		SHA256: sha, Source: "forager", Path: oldRel,
		Label: "good", LabelSource: "cyclotron:sighted",
	}); err != nil {
		t.Fatal(err)
	}

	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker()}
	resp := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{
		{SHA256: sha, Ruling: "good", OldPath: oldRel},
	}})
	if resp.Moved != 1 || resp.Failed != 0 {
		t.Fatalf("relocation response = %+v", resp)
	}
	if _, err := os.Stat(oldAbs); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hot-pool copy survived: %v", err)
	}

	sample, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatal(err)
	}
	if sample.Label != "good" {
		t.Errorf("label = %q, want good (unchanged)", sample.Label)
	}
	if sample.LabelSource != "cyclotron:sighted" {
		t.Errorf("label_source = %q, want cyclotron:sighted — a relocation overwrote the classifier's attribution", sample.LabelSource)
	}
	if !strings.HasPrefix(sample.Path, "good/") {
		t.Errorf("path = %q, want a good/ tree", sample.Path)
	}
}

// TestHandleIncomingLocationsClassified: the two halves of the pool are served
// separately, and a bad class is refused rather than quietly draining the wrong
// one.
func TestHandleIncomingLocationsClassified(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)
	for _, sample := range []*hopper.Sample{
		{SHA256: repeat("1"), Path: "incoming/forager/open.bin", Label: "unknown"},
		{SHA256: repeat("2"), Path: "incoming/forager/judged.bin", Label: "good", LabelSource: "promoter"},
	} {
		if err := db.InsertSample(ctx, sample); err != nil {
			t.Fatal(err)
		}
	}
	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker()}

	fetch := func(class string) incomingLocationsResponse {
		t.Helper()
		before := time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
		url := "/v1/storage/incoming?limit=10&before=" + before
		if class != "" {
			url += "&class=" + class
		}
		rec := httptest.NewRecorder()
		api.handleIncomingLocations(rec, httptest.NewRequest(http.MethodGet, url, http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("class=%q status = %d: %s", class, rec.Code, rec.Body.String())
		}
		var out incomingLocationsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// Default is the unknown half, so an old client keeps its behaviour.
	for _, class := range []string{"", "unknown"} {
		got := fetch(class)
		if len(got.Locations) != 1 || got.Locations[0].Path != "incoming/forager/open.bin" {
			t.Fatalf("class=%q locations = %+v", class, got.Locations)
		}
		if got.Locations[0].Label != "unknown" {
			t.Errorf("class=%q label = %q", class, got.Locations[0].Label)
		}
	}

	got := fetch("classified")
	if len(got.Locations) != 1 || got.Locations[0].Path != "incoming/forager/judged.bin" {
		t.Fatalf("classified locations = %+v", got.Locations)
	}
	if got.Locations[0].Label != "good" {
		t.Errorf("classified label = %q, want good — this is the ruling the client echoes back", got.Locations[0].Label)
	}

	rec := httptest.NewRecorder()
	api.handleIncomingLocations(rec, httptest.NewRequest(http.MethodGet, "/v1/storage/incoming?class=sideways", http.NoBody))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("class=sideways status = %d, want 400", rec.Code)
	}
}

// TestHandleTriageSightedRulings covers the sighted pool's two flows: the
// demote-sighted backfill (bad/foraged -> sighted/foraged, subpath mirrored)
// and promoter's re-promotion (sighted/foraged ->
// bad/foraged-quarantine).
func TestHandleTriageSightedRulings(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db := newCatalog(t)
	api := &apiServer{results: db.st, dataRoot: root, tracker: newWorkerTracker()}

	seed := func(rel, label, source string) string {
		t.Helper()
		abs := filepath.Join(root, rel)
		content := []byte(rel)
		sha := testSHA256(content)
		if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(abs, content, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := db.InsertSample(ctx, &hopper.Sample{
			SHA256: sha, Source: "test", Path: rel, Label: label, LabelSource: source,
		}); err != nil {
			t.Fatalf("InsertSample: %v", err)
		}
		return sha
	}
	rule := func(sha, ruling, source string) triageResult {
		t.Helper()
		resp := callTriage(t, api, triageRequest{Verdicts: []triageVerdict{{SHA256: sha, Ruling: ruling, Source: source}}})
		if resp.Failed != 0 {
			t.Fatalf("%s: failed=%d results=%+v", ruling, resp.Failed, resp.Results)
		}
		return resp.Results[0]
	}

	// Backfill demotion: bad/foraged -> sighted/foraged with the
	// subpath mirrored, relabeled sighted with the client-supplied source.
	shaA := seed(filepath.Join("bad", "foraged", "npm", "registry", "socket", "evil", "evil-1.0.tgz"), "bad", "harvest")
	res := rule(shaA, "sighted", "sighted-backfill")
	wantA := filepath.Join("sighted", "foraged", "npm", "registry", "socket", "evil", "evil-1.0.tgz")
	if res.NewPath != wantA {
		t.Fatalf("demote path = %q, want %q", res.NewPath, wantA)
	}
	if _, err := os.Stat(filepath.Join(root, wantA)); err != nil {
		t.Fatalf("moved file missing: %v", err)
	}
	samp, err := db.SampleBySHA256(ctx, shaA)
	if err != nil {
		t.Fatalf("SampleBySHA256: %v", err)
	}
	if samp.Label != "sighted" || samp.LabelSource != "sighted-backfill" || samp.Path != wantA {
		t.Fatalf("row after demote: label=%q source=%q path=%q", samp.Label, samp.LabelSource, samp.Path)
	}
	// Idempotent re-run.
	if again := rule(shaA, "sighted", "sighted-backfill"); again.Status != "noop" {
		t.Fatalf("re-run status = %q, want noop", again.Status)
	}

	// Relocation: forager's version-matched purl re-flag relabels DB-only, so
	// a sighted-labeled row can still sit under unknown/foraged. The sighted
	// ruling is tree-aware: it must move the file rather than noop on label.
	shaB := seed(filepath.Join("unknown", "foraged", "pypi", "registry", "osv", "pkg", "pkg-2.0.tgz"), "sighted", "forager")
	res = rule(shaB, "sighted", "")
	wantRelo := filepath.Join("sighted", "foraged", "pypi", "registry", "osv", "pkg", "pkg-2.0.tgz")
	if res.Status != "moved" || res.NewPath != wantRelo {
		t.Fatalf("relocation status=%q path=%q, want moved %q", res.Status, res.NewPath, wantRelo)
	}
	if again := rule(shaB, "sighted", ""); again.Status != "noop" {
		t.Fatalf("relocation re-run status = %q, want noop", again.Status)
	}

	// Promoter re-promotion: sighted/foraged ->
	// bad/foraged-quarantine, subpath mirrored, default promoter source.
	res = rule(shaA, "bad", "")
	wantB := filepath.Join("bad", "foraged-quarantine", "npm", "registry", "socket", "evil", "evil-1.0.tgz")
	if res.NewPath != wantB {
		t.Fatalf("re-promote path = %q, want %q", res.NewPath, wantB)
	}
	samp, err = db.SampleBySHA256(ctx, shaA)
	if err != nil {
		t.Fatalf("SampleBySHA256: %v", err)
	}
	if samp.Label != "bad" || samp.LabelSource != "promoter" {
		t.Fatalf("row after re-promote: label=%q source=%q", samp.Label, samp.LabelSource)
	}

	// Acquittal out of a destination tree: bad/foraged-quarantine →
	// good/foraged-promote. The quarantine tree is a source root, so the subpath
	// survives the round trip instead of collapsing to a flat basename.
	res = rule(shaA, "good", "cyclotron:acquit")
	wantC := filepath.Join("good", "foraged-promote", "npm", "registry", "socket", "evil", "evil-1.0.tgz")
	if res.NewPath != wantC {
		t.Fatalf("acquit path = %q, want %q", res.NewPath, wantC)
	}
	if _, err := os.Stat(filepath.Join(root, wantC)); err != nil {
		t.Fatalf("acquitted file missing: %v", err)
	}
	samp, err = db.SampleBySHA256(ctx, shaA)
	if err != nil {
		t.Fatalf("SampleBySHA256: %v", err)
	}
	if samp.Label != "good" || samp.LabelSource != "cyclotron:acquit" || samp.Path != wantC {
		t.Fatalf("row after acquit: label=%q source=%q path=%q", samp.Label, samp.LabelSource, samp.Path)
	}
}
