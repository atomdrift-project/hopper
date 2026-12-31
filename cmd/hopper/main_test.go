package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/jackc/pgx/v5"
)

func mustWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// useTestClassifier stands in for postdoc, so tests need no postdoc binary:
// every file it is asked about is a sample of type "test".
func useTestClassifier(t *testing.T) {
	t.Helper()
	original := classifyFiles
	classifyFiles = func(_ context.Context, paths []string) (map[string]string, error) {
		types := make(map[string]string, len(paths))
		for _, p := range paths {
			types[p] = "test"
		}
		return types, nil
	}
	t.Cleanup(func() { classifyFiles = original })
}

func TestNPMWalkBeforeSidecar(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "incoming", "forager", "javascript", "npmjs.org", "_", "cuoshuer-engine")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "cuoshuer-engine-1.0.2.tgz")
	mustWriteFile(t, p, []byte("example package bytes"))
	walk := func() *hopper.Sample {
		r, err := hashFile(t.Context(), labeledPath{path: p, label: "unknown"}, "fs", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r.sample
	}
	if s := walk(); s.PURLBase != "pkg:npm/cuoshuer-engine" || s.Version != "1.0.2" || s.Provenance != nil || s.FetchedAt != nil {
		t.Fatalf("before sidecar: %+v", s)
	}
	mustWriteFile(t, p+sidecarSuffix, []byte(`{"package":{"purl":"pkg:npm/actual@2.0.0"}}`))
	if s := walk(); s.PURLBase != "pkg:npm/actual" || s.Version != "2.0.0" {
		t.Fatalf("sidecar did not win: %+v", s)
	}
}

func TestAttachSidecarProvenance(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "pkg-1.0.0.tgz")
	if err := os.WriteFile(artifact, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	sidecar := `{"schema_version":"1.0","fetch":{"at":"2026-06-12T16:33:17Z"},"registry":{"source_id":"npm"}}`
	if err := os.WriteFile(artifact+sidecarSuffix, []byte(sidecar), 0o644); err != nil {
		t.Fatal(err)
	}

	var s hopper.Sample
	attachSidecarProvenance(&s, artifact)
	if len(s.Provenance) == 0 {
		t.Fatal("provenance not loaded from sidecar")
	}
	if s.FetchedAt == nil || s.FetchedAt.UTC().Format(time.RFC3339) != "2026-06-12T16:33:17Z" {
		t.Errorf("fetched_at = %v, want 2026-06-12T16:33:17Z", s.FetchedAt)
	}

	// No sidecar: both stay unset.
	var s2 hopper.Sample
	attachSidecarProvenance(&s2, filepath.Join(dir, "nope.tgz"))
	if s2.Provenance != nil || s2.FetchedAt != nil {
		t.Error("missing sidecar should leave provenance/fetched_at unset")
	}

	// A corpus sidecar names no package; its fetch URL and feed record are the
	// claims, and they win over what the path parse guessed.
	corpus := filepath.Join(dir, "virussign.com_f8c6.vir")
	if err := os.WriteFile(corpus, []byte("y"), 0o644); err != nil {
		t.Fatal(err)
	}
	corpusSidecar := `{"schema_version":"1.0","artifact":{"filename":"virussign.com_f8c6.vir"},` +
		`"fetch":{"at":"2026-09-04T16:52:38Z","url":"http://samples.virussign.com/samples/virussign.com_20260904_LimitedFree.zip","category":"bad","collector":"forager"},` +
		`"feed":{"source_id":"virussign","format":"virussign.v1","url":"http://samples.virussign.com/samples/virussign.com_20260904_LimitedFree.zip","at":"2026-09-04T05:07:50Z","status":"complete"}}`
	if err := os.WriteFile(corpus+sidecarSuffix, []byte(corpusSidecar), 0o644); err != nil {
		t.Fatal(err)
	}
	s3 := hopper.Sample{Feed: "malwarebazaar", Domain: "sha256", Package: "325d52fc"}
	attachSidecarProvenance(&s3, corpus)
	if s3.Feed != "virussign" || s3.Domain != "virussign.com" {
		t.Errorf("feed/domain = %q/%q, want virussign/virussign.com (from sidecar)", s3.Feed, s3.Domain)
	}
	if s3.URL != "http://samples.virussign.com/samples/virussign.com_20260904_LimitedFree.zip" {
		t.Errorf("URL = %q, want the sidecar's fetch url", s3.URL)
	}
	if s3.Package != "325d52fc" {
		t.Errorf("Package = %q, want the path's answer kept when the sidecar names none", s3.Package)
	}

	// A sidecar whose only package claim is a versioned PURL claims the
	// release, as the upload handler reads the same record.
	scoped := filepath.Join(dir, "svg-500-0.51.0.tgz")
	if err := os.WriteFile(scoped, []byte("z"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scoped+sidecarSuffix, []byte(`{"schema_version":"1.0","package":{"purl":"pkg:npm/%40material-symbols/svg-500@0.51.0?checksum=sha1:315dc477"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	s4 := hopper.Sample{Version: "500-0.51.0"}
	attachSidecarProvenance(&s4, scoped)
	if s4.Version != "0.51.0" || s4.PURLBase != "pkg:npm/%40material-symbols/svg-500" {
		t.Errorf("PURL-only sidecar = (%q, %q), want (pkg:npm/%%40material-symbols/svg-500, 0.51.0)", s4.PURLBase, s4.Version)
	}
}

func TestStartEnumerationSkipsSidecars(t *testing.T) {
	useTestClassifier(t)
	dir := t.TempDir()
	sample := filepath.Join(dir, "pkg-1.0.0.tar.gz")
	sidecar := sample + sidecarSuffix
	for _, p := range []string{sample, sidecar} {
		if err := os.WriteFile(p, []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var got []string
	stream := startEnumeration(context.Background(), dir, time.Time{}, nil)
	for lp := range stream.paths {
		got = append(got, filepath.Base(lp.path))
	}
	if err := <-stream.done; err != nil {
		t.Fatal(err)
	}

	if len(got) != 1 || got[0] != "pkg-1.0.0.tar.gz" {
		t.Fatalf("enumeration = %v, want only the sample (sidecar must be skipped)", got)
	}
}

func TestStartEnumerationSkipsStaging(t *testing.T) {
	useTestClassifier(t)
	dir := t.TempDir()
	sample := filepath.Join(dir, "pkg-1.0.0.tgz")
	staged := filepath.Join(dir, stagingDirName, "pkg-unpkg.tgz")     // in a .tmp staging dir
	legacy := filepath.Join(dir, "evil-pkg"+legacyUnpkgScratchSuffix) // pre-staging scratch name
	drainoTemp := filepath.Join(dir, movePartialPrefixes[0]+"1234")
	mustMkdirAll(t, filepath.Dir(staged))
	for _, p := range []string{sample, staged, legacy, drainoTemp} {
		if err := os.WriteFile(p, []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var got []string
	stream := startEnumeration(context.Background(), dir, time.Time{}, nil)
	for lp := range stream.paths {
		got = append(got, filepath.Base(lp.path))
	}
	if err := <-stream.done; err != nil {
		t.Fatal(err)
	}

	if len(got) != 1 || got[0] != "pkg-1.0.0.tgz" {
		t.Fatalf("enumeration = %v, want only the sample (staging artifacts must be skipped)", got)
	}
}

func TestIsStagingPath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"bad/foraged/javascript/pkg/.tmp/pkg-unpkg.tgz", true},
		{"good/.tmp/x.tgz", true},
		{".tmp/x.tgz", true},
		{"good/.partial-1104359443", true}, // legacy vendor-fetch scratch file
		{"pending/foraged/.draino-1104359443", true},
		{"bad/foraged/javascript/npmjs.org/kmsec.uk/chalk-pro/chalk-pro-unpkg-tmp.tgz", true},
		{"bad/foraged/pkg-1.0.0.tgz", false},
		{"good/foo.tmp.tgz", false},            // ".tmp" as a substring, not a path component
		{"good/foo.partial-1104359443", false}, // prefix must match the basename
		{"incoming/uploads/sample.bin", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isStagingPath(filepath.FromSlash(tt.path)); got != tt.want {
			t.Errorf("isStagingPath(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustMkdirAll(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustRename(t *testing.T, oldPath, newPath string) {
	t.Helper()
	if err := os.Rename(oldPath, newPath); err != nil {
		t.Fatal(err)
	}
}

func mustStat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestIsMarkerFile(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"._malware.whl.BENIGN", true},
		{"._malware.whl.BAD", true},
		{"._an177-0.1.0-py3-none-any.whl.BENIGN", true},
		{"malware.whl", false},
		{"malware.whl.BENIGN", false}, // missing ._ prefix
		{"._malware.whl", false},      // missing suffix
		{".BENIGN", false},            // no ._ prefix
		{"._foo.BAD.extra", false},    // suffix not terminal
	}
	for _, tt := range tests {
		if got := isMarkerFile(tt.name); got != tt.want {
			t.Errorf("isMarkerFile(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestWalkFilesSkipsMarkers(t *testing.T) {
	useTestClassifier(t)
	dir := t.TempDir()
	// Create a real sample and a marker file.
	mustWriteFile(t, filepath.Join(dir, "malware.whl"), []byte("sample content!"))
	mustWriteFile(t, filepath.Join(dir, "._malware.whl.BENIGN"), nil)
	mustWriteFile(t, filepath.Join(dir, "._other.exe.BAD"), nil)
	mustWriteFile(t, filepath.Join(dir, "legit.bin"), []byte("another sample!"))

	// Markers, forager's metadata sidecars and its in-flight downloads are
	// dropped by the walk itself, before anything classifies them.
	mustWriteFile(t, filepath.Join(dir, ".forager-0123456789abcdef0123456789abcdef.tmp"), []byte("partial download"))
	mustWriteFile(t, filepath.Join(dir, ".abc.sidecar.json"), []byte("{}"))
	var got []string
	_, err := enumerate(t.Context(), dir, time.Time{}, nil, func(lp labeledPath) bool {
		got = append(got, filepath.Base(lp.path))
		return true
	})
	if err != nil {
		t.Fatalf("enumerate: %v", err)
	}

	// Only real samples should appear, not marker files.
	if len(got) != 2 {
		t.Fatalf("enumerate returned %d files %v, want 2 (malware.whl, legit.bin)", len(got), got)
	}
	for _, name := range got {
		if isMarkerFile(name) {
			t.Errorf("walker emitted marker file %q", name)
		}
	}
}

func TestHashCacheHitMiss(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cache.db")
	c, err := openHashCache(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("openHashCache: %v", err)
	}
	defer c.close(t.Context())

	// Write a sample file to get real stat values.
	samplePath := filepath.Join(t.TempDir(), "sample.bin")
	mustWriteFile(t, samplePath, []byte("hello world 123"))
	info := mustStat(t, samplePath)
	k := fileKey(info)

	// Miss on empty cache.
	if _, _, ok := c.lookup(t.Context(), k); ok {
		t.Fatal("expected cache miss on empty cache")
	}

	// Store and hit.
	c.store(t.Context(), k, "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234", false)
	sha, _, ok := c.lookup(t.Context(), k)
	if !ok {
		t.Fatal("expected cache hit after store")
	}
	if sha != "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234" {
		t.Fatalf("cached sha = %q", sha)
	}

	// Miss on different size.
	bigger := k
	bigger.size++
	if _, _, ok := c.lookup(t.Context(), bigger); ok {
		t.Fatal("expected cache miss for different size")
	}

	// Miss on different mtime.
	touched := k
	touched.mtime++
	if _, _, ok := c.lookup(t.Context(), touched); ok {
		t.Fatal("expected cache miss for different mtime")
	}
}

func TestHashCachePersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cache.db")

	// Write an entry and close.
	c, err := openHashCache(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("openHashCache: %v", err)
	}
	c.store(t.Context(), cacheKey{dev: 42, inode: 999, size: 1024, mtime: fixedTime().UnixNano()}, "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234", false)
	c.close(t.Context())

	// Reopen and verify the entry survived.
	c2, err := openHashCache(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer c2.close(t.Context())

	sha, _, ok := c2.lookup(t.Context(), cacheKey{dev: 42, inode: 999, size: 1024, mtime: fixedTime().UnixNano()})
	if !ok {
		t.Fatal("expected cache hit after reopen")
	}
	if sha != "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234" {
		t.Fatalf("persisted sha = %q", sha)
	}
}

func TestHashCachePersistenceWithHighBitIdentifiers(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cache.db")
	const (
		dev   = uint64(1)<<63 | 42
		inode = ^uint64(0) - 17
		want  = "1234567812345678123456781234567812345678123456781234567812345678"
	)
	c, err := openHashCache(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	c.store(t.Context(), cacheKey{dev: dev, inode: inode, size: 2048, mtime: fixedTime().UnixNano()}, want, false)
	c.close(t.Context())

	c, err = openHashCache(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close(t.Context())
	got, _, ok := c.lookup(t.Context(), cacheKey{dev: dev, inode: inode, size: 2048, mtime: fixedTime().UnixNano()})
	if !ok || got != want {
		t.Fatalf("high-bit cache lookup = %q, %v; want %q, true", got, ok, want)
	}
}

func TestHashCacheRetainsBatchAfterCanceledFlush(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cache.db")
	const want = "abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01"
	c, err := openHashCache(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	c.store(t.Context(), cacheKey{dev: 7, inode: 11, size: 4096, mtime: fixedTime().UnixNano()}, want, false)

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	c.flush(canceled)
	c.close(canceled)

	c, err = openHashCache(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close(t.Context())
	got, _, ok := c.lookup(t.Context(), cacheKey{dev: 7, inode: 11, size: 4096, mtime: fixedTime().UnixNano()})
	if !ok || got != want {
		t.Fatalf("cache lookup after retry = %q, %v; want %q, true", got, ok, want)
	}
}

func fixedTime() time.Time {
	return time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
}

func TestHashCacheConcurrent(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cache.db")
	c, err := openHashCache(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("openHashCache: %v", err)
	}
	defer c.close(t.Context())

	const n = 5000
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			ino := uint64(i)
			sha := fmt.Sprintf("%064x", i)
			c.store(t.Context(), cacheKey{dev: 1, inode: ino, size: 100, mtime: fixedTime().UnixNano()}, sha, false)
			got, _, ok := c.lookup(t.Context(), cacheKey{dev: 1, inode: ino, size: 100, mtime: fixedTime().UnixNano()})
			if !ok {
				t.Errorf("miss for inode %d after store", ino)
				return
			}
			if got != sha {
				t.Errorf("inode %d: got %q, want %q", ino, got, sha)
			}
		})
	}
	wg.Wait()
}

func TestHashFileWithCache(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cache.db")
	c, err := openHashCache(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("openHashCache: %v", err)
	}
	defer c.close(t.Context())

	samplePath := filepath.Join(t.TempDir(), "sample.bin")
	mustWriteFile(t, samplePath, []byte("sample content!"))

	// First call: cache miss, computes hash and stores it.
	hr1, err := hashFile(t.Context(), labeledPath{path: samplePath, label: "bad"}, "harvest", c, nil)
	if err != nil {
		t.Fatalf("hashFile (miss): %v", err)
	}

	// Second call: cache hit, should return same hash without re-reading.
	hr2, err := hashFile(t.Context(), labeledPath{path: samplePath, label: "bad"}, "harvest", c, nil)
	if err != nil {
		t.Fatalf("hashFile (hit): %v", err)
	}
	if hr1.sample.SHA256 != hr2.sample.SHA256 {
		t.Fatalf("cache returned different hash: %q vs %q", hr1.sample.SHA256, hr2.sample.SHA256)
	}
}

func withArgs(args []string, fn func()) {
	old := os.Args
	os.Args = args
	defer func() { os.Args = old }()
	fn()
}

func TestCmdInit(t *testing.T) {
	dsn := os.Getenv("HOPPER_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("HOPPER_TEST_PG_DSN not set (a disposable Postgres database)")
	}
	if strings.Contains(dsn, "hopper-db") {
		t.Fatal("HOPPER_TEST_PG_DSN names the production host; this test writes data")
	}
	schema := fmt.Sprintf("init_%d", time.Now().UnixNano())
	// Twice: the second finds the tables and upgrades them.
	for range 2 {
		withArgs([]string{"hopper", "init", "-db", dsn, "-store", schema}, func() {
			if err := cmdInit(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
	st, pool, err := openExistingStore(t.Context(), dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if n, _, err := st.Count(t.Context(), 0); err != nil || n != 0 {
		t.Errorf("fresh store: %d files, %v", n, err)
	}
	if _, err := pool.Exec(t.Context(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
		t.Errorf("drop schema: %v", err)
	}
}

func TestRun(t *testing.T) {
	// Unknown command returns error.
	withArgs([]string{"hopper", "bogus"}, func() {
		err := run(t.Context())
		if err == nil || err.Error() != "unknown command: bogus" {
			t.Errorf("expected unknown command error, got %v", err)
		}
	})
}

func TestHashFileTooSmall(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "tiny.bin")
	mustWriteFile(t, small, []byte("short"))

	_, err := hashFile(t.Context(), labeledPath{path: small, label: "bad"}, "test", nil, nil)
	if !errors.Is(err, errTooSmall) {
		t.Errorf("expected errTooSmall, got %v", err)
	}
}

func TestHashFileTooLarge(t *testing.T) {
	// Verify the default cap matches defaultMaxFileSize.
	if maxFileSize != defaultMaxFileSize {
		t.Errorf("maxFileSize = %d, want %d", maxFileSize, defaultMaxFileSize)
	}
}

func TestWalkFilesSkipsGitDir(t *testing.T) {
	useTestClassifier(t)
	dir := t.TempDir()
	mustMkdirAll(t, filepath.Join(dir, ".git", "objects"))
	mustWriteFile(t, filepath.Join(dir, ".git", "objects", "pack.idx"), []byte("git internal!"))
	mustWriteFile(t, filepath.Join(dir, "sample.bin"), []byte("real sample!!!"))

	var got []string
	_, err := enumerate(t.Context(), dir, time.Time{}, nil, func(lp labeledPath) bool {
		got = append(got, filepath.Base(lp.path))
		return true
	})
	if err != nil {
		t.Fatalf("enumerate: %v", err)
	}

	if len(got) != 1 || got[0] != "sample.bin" {
		t.Errorf("enumerate returned %v, want just [sample.bin]", got)
	}
}

func TestNewLitmusServer(t *testing.T) {
	s := newLitmusServer(litmusConfig{Bin: "/usr/bin/litmus", MaxWorkers: 4})
	if s.Workers() != 4 {
		t.Errorf("Workers = %d, want 4", s.Workers())
	}
	if s.bin != "/usr/bin/litmus" {
		t.Errorf("bin = %q", s.bin)
	}

	// Defaults: bin falls back to "postdoc" (the worker/coordinator binary),
	// workers to max(2, NumCPU/2).
	s2 := newLitmusServer(litmusConfig{})
	if s2.bin != "postdoc" {
		t.Errorf("default bin = %q, want postdoc", s2.bin)
	}
	wantWorkers := max(2, runtime.NumCPU()/2)
	if s2.Workers() != wantWorkers {
		t.Errorf("default Workers = %d, want %d", s2.Workers(), wantWorkers)
	}
}

func TestFlagWasSet(t *testing.T) {
	f := flag.NewFlagSet("test", flag.ContinueOnError)
	postdoc := f.String("postdoc", "postdoc", "")
	cleave := f.String("cleave", "cleave", "")
	parseFlags(f, []string{"--postdoc", "/opt/postdoc"})

	if !flagWasSet(f, "postdoc") {
		t.Fatal("flagWasSet(postdoc) = false, want true")
	}
	if flagWasSet(f, "cleave") {
		t.Fatal("flagWasSet(cleave) = true, want false")
	}
	if *postdoc != "/opt/postdoc" {
		t.Fatalf("postdoc = %q, want /opt/postdoc", *postdoc)
	}
	if *cleave != "cleave" {
		t.Fatalf("cleave = %q, want cleave", *cleave)
	}
}

func TestPostdocClassify(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "postdoc")
	// Reject any unexpected argv, just as the real CLI does, and recognize
	// only the first of the two files.
	script := "#!/bin/sh\n[ \"$1\" = iter-files ] && [ \"$2\" = -- ] && [ $# = 4 ] || exit 2\n" +
		"printf '{\"path\":\"%s\",\"type\":\"elf\",\"sz\":1}\\n' \"$3\"\n"
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	old := postdocBinary
	postdocBinary = binary
	t.Cleanup(func() { postdocBinary = old })

	sample, other := filepath.Join(dir, "sample"), filepath.Join(dir, "README")
	got, err := postdocClassify(t.Context(), []string{sample, other})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[sample] != "elf" {
		t.Fatalf("types = %v, want only %s as elf", got, sample)
	}

	postdocBinary = filepath.Join(dir, "absent")
	if _, err := postdocClassify(t.Context(), []string{sample}); err == nil {
		t.Fatal("a postdoc that cannot run must fail the batch")
	}
}

func TestValidateRequiredMountsFailsClosed(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "incoming"), 0o755); err != nil {
		t.Fatal(err)
	}
	original := mountPointProbe
	mountPointProbe = func(string) (bool, string, error) { return false, "", nil }
	t.Cleanup(func() { mountPointProbe = original })
	if err := validateRequiredMounts(root, []string{"incoming"}); err == nil {
		t.Fatal("expected an ordinary directory to fail the required-mount check")
	}
}

func TestExtractPathProvenance(t *testing.T) {
	tests := []struct {
		name  string
		path  string
		label string
		want  pathProvenance
	}{
		// Legacy harvest layout — preserved for the relayout transition.
		{
			name:  "legacy bad harvest with feed+ecosystem",
			path:  "/srv/data/bad/harvest/opensourcemalware/pypi/pkg.whl",
			label: "bad",
			want:  pathProvenance{feed: "opensourcemalware", ecosystem: "pypi"},
		},
		{
			name:  "legacy good harvest with ecosystem only",
			path:  "/srv/data/good/harvest/npm/pkg.tgz",
			label: "good",
			want:  pathProvenance{ecosystem: "npm"},
		},
		{
			name:  "legacy unknown harvest with ecosystem only",
			path:  "/srv/data/unknown/harvest/crates/pkg.crate",
			label: "unknown",
			want:  pathProvenance{ecosystem: "crates"},
		},
		{
			name:  "legacy bare harvest marker",
			path:  "/srv/harvest/osv/maven/pkg.jar",
			label: "bad",
			want:  pathProvenance{feed: "osv", ecosystem: "maven"},
		},
		// New foraged layout: runtime/domain/feed/name/file (no version dir).
		{
			name:  "foraged bad: full provenance",
			path:  "/srv/data/bad/foraged/javascript/npmjs.org/aikido.dev/lodash/lodash-4.17.21.tgz",
			label: "bad",
			want: pathProvenance{
				ecosystem: "javascript",
				domain:    "npmjs.org",
				feed:      "aikido.dev",
				pkg:       "lodash",
			},
		},
		{
			name:  "foraged good: registry-as-feed",
			path:  "/srv/data/good/foraged/python/pythonhosted.org/pypi.org/requests/requests-2.31.0.tar.gz",
			label: "good",
			want: pathProvenance{
				ecosystem: "python",
				domain:    "pythonhosted.org",
				feed:      "pypi.org",
				pkg:       "requests",
			},
		},
		{
			name:  "foraged with _unknown placeholders normalizes to empty",
			path:  "/srv/data/bad/foraged/windows/_unknown/abuse.ch/_unknown/evil.exe",
			label: "bad",
			want: pathProvenance{
				ecosystem: "windows",
				feed:      "abuse.ch",
			},
		},
		{
			// forager writes a scoped name as two directory levels, so the
			// package is everything past the feed — not just the scope.
			name:  "pending foraged scoped name spans two components",
			path:  "/srv/data/pending/foraged/javascript/npmjs.org/_/@vue/cli/cli-5.0.0.tgz",
			label: "unknown",
			want: pathProvenance{
				ecosystem: "javascript",
				domain:    "npmjs.org",
				feed:      "npmjs.org",
				pkg:       "@vue/cli",
			},
		},
		{
			// Promotion preserves the discovery subpath, so provenance is still
			// recoverable one level deeper — in whichever grammar wrote it.
			name:  "promoted foraged sample keeps its provenance",
			path:  "/srv/data/good/foraged-promote/javascript/npmjs.org/aikido.dev/lodash/lodash-4.17.21.tgz",
			label: "good",
			want: pathProvenance{
				ecosystem: "javascript",
				domain:    "npmjs.org",
				feed:      "aikido.dev",
				pkg:       "lodash",
			},
		},
		{
			name:  "quarantined upload keeps its coordinate",
			path:  "/srv/data/bad/foraged-quarantine/pkg/npm/lodash/4.17.21/lodash-4.17.21.tgz",
			label: "bad",
			want: pathProvenance{
				ecosystem: "npm",
				pkg:       "lodash",
				version:   "4.17.21",
				purl:      "pkg:npm/lodash@4.17.21",
			},
		},
		// A ruling keeps everything below pending/, producer included (see
		// rulingSubpath). Until 2026-12-13 the producer was read as the runtime:
		// a promoted scan upload came out as ecosystem "scan", domain "pkg" and
		// feed "cargo", and every walk overwrote the location's real feed.
		{
			name:  "promoted scan upload keeps its coordinate",
			path:  "/srv/data/good/foraged-promote/scan/pkg/npm/@nocobase/cli-v1/2.2.46/cli-v1-2.2.46.tgz",
			label: "good",
			want: pathProvenance{
				ecosystem: "npm",
				pkg:       "@nocobase/cli-v1",
				version:   "2.2.46",
				purl:      "pkg:npm/%40nocobase/cli-v1@2.2.46",
			},
		},
		{
			name:  "quarantined forager sample keeps its feed",
			path:  "/srv/data/bad/foraged-quarantine/forager/javascript/npmjs.org/aikido/@girs/abi-3.0/@girs-abi-3.0-4.7.0.tgz",
			label: "bad",
			want: pathProvenance{
				ecosystem: "javascript",
				domain:    "npmjs.org",
				feed:      "aikido",
				pkg:       "@girs/abi-3.0",
			},
		},
		{
			name:  "sighted scan upload keeps its coordinate",
			path:  "/srv/data/sighted/foraged/scan/pkg/cargo/rialo-s-loader-v4-program/0.5.0-alpha.0/rialo-s-loader-v4-program-0.5.0-alpha.0.crate",
			label: "sighted",
			want: pathProvenance{
				ecosystem: "cargo",
				pkg:       "rialo-s-loader-v4-program",
				version:   "0.5.0-alpha.0",
				purl:      "pkg:cargo/rialo-s-loader-v4-program@0.5.0-alpha.0",
			},
		},
		{
			name:  "quarantined sighted fetch keeps its feed",
			path:  "/srv/data/bad/foraged-quarantine/forager/sighted/sha256/triage/0aa82d15/0aa82d15",
			label: "bad",
			want: pathProvenance{
				ecosystem: "sighted",
				feed:      "triage",
				pkg:       "0aa82d15",
			},
		},
		{
			name:  "reviewed upload keeps its origin domain",
			path:  "/srv/data/review/foraged-bad-review/sha/example.com/3f/a9/3fa9c1/tool.tgz",
			label: "unknown",
			want:  pathProvenance{domain: "example.com"},
		},
		{
			name:  "foraged with _ feed collapse expands to domain",
			path:  "/srv/data/good/foraged/javascript/npmjs.org/_/lodash/lodash-1.0.0.tgz",
			label: "good",
			want: pathProvenance{
				ecosystem: "javascript",
				domain:    "npmjs.org",
				feed:      "npmjs.org",
				pkg:       "lodash",
			},
		},
		// The incoming tree: forager's bad-feed corpora write the foraged grammar
		// under the collector's name and rely on the walk, so the path must
		// name the feed or the row is unattributed (2026-09-06: every virussign
		// row in the pool had a blank feed and domain).
		{
			name:  "incoming corpus drop names domain and feed",
			path:  "/srv/data/incoming/forager/_unknown/virussign.com/virussign/325d52fc/virussign.com_f8c6.vir",
			label: "unknown",
			want: pathProvenance{
				domain: "virussign.com",
				feed:   "virussign",
				pkg:    "325d52fc",
			},
		},
		{
			// A sighting-driven fetch is filed by digest: "sha256" sits in the
			// domain slot and must not become a download domain.
			name:  "incoming sighted fetch keeps the digest tier out of domain",
			path:  "/srv/data/incoming/forager/sighted/sha256/triage/0aa82d15/0aa82d15",
			label: "unknown",
			want: pathProvenance{
				ecosystem: "sighted",
				feed:      "triage",
				pkg:       "0aa82d15",
			},
		},
		// Curated datasets: the collection is the feed, whatever it holds.
		{
			name:  "dataset collection is the feed",
			path:  "/srv/data/bad/datasets/various/Backstabber's Knife Collection/Backstabber's Knife Collection/samples/npm/ngx-bootstrap/20.0.6/ngx-bootstrap-20.0.6.tgz",
			label: "bad",
			want:  pathProvenance{feed: "backstabbers-knife-collection"},
		},
		{
			name:  "dataset hash dump is the feed",
			path:  "/srv/data/bad/datasets/various/VirusShare/VirusShare_00003bc254881091a234e81e6bb1cef0",
			label: "bad",
			want:  pathProvenance{feed: "virusshare"},
		},
		{
			name:  "dataset group with no collection is not a feed",
			path:  "/srv/data/bad/datasets/misc/loose.exe",
			label: "bad",
			want:  pathProvenance{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractPathProvenance(tt.path, tt.label)
			if got != tt.want {
				t.Fatalf("extractPathProvenance() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestStripDataRoot(t *testing.T) {
	t.Run("direct prefix match", func(t *testing.T) {
		got := stripDataRoot("/srv/data/unknown/harvest/new/crates/foo.crate", "/srv/data/")
		want := "unknown/harvest/new/crates/foo.crate"
		if got != want {
			t.Errorf("stripDataRoot = %q, want %q", got, want)
		}
	})

	t.Run("symlinked prefix resolved via EvalSymlinks", func(t *testing.T) {
		// Create: tmp/real/bad/sample.bin and tmp/link → tmp/real
		// dataRoot prefix is "tmp/real/", DB path uses "tmp/link/bad/sample.bin".
		tmp := t.TempDir()
		realDir := filepath.Join(tmp, "real")
		mustMkdirAll(t, filepath.Join(realDir, "bad"))
		mustWriteFile(t, filepath.Join(realDir, "bad", "sample.bin"), []byte("x"))

		linkDir := filepath.Join(tmp, "link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		prefix := realDir + string(filepath.Separator)
		dbPath := filepath.Join(linkDir, "bad", "sample.bin")
		got := stripDataRoot(dbPath, prefix)
		want := filepath.Join("bad", "sample.bin")
		if got != want {
			t.Errorf("stripDataRoot(%q, %q) = %q, want %q", dbPath, prefix, got, want)
		}
	})

	t.Run("intermediate symlink resolved via EvalSymlinks", func(t *testing.T) {
		// Create: tmp/target/sub/file.txt and tmp/alias → tmp/target
		// dataRoot is "tmp/target/sub/", DB path is "tmp/alias/sub/file.txt".
		tmp := t.TempDir()
		targetDir := filepath.Join(tmp, "target")
		mustMkdirAll(t, filepath.Join(targetDir, "sub"))
		mustWriteFile(t, filepath.Join(targetDir, "sub", "file.txt"), []byte("y"))

		aliasDir := filepath.Join(tmp, "alias")
		if err := os.Symlink(targetDir, aliasDir); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		prefix := filepath.Join(targetDir, "sub") + string(filepath.Separator)
		dbPath := filepath.Join(aliasDir, "sub", "file.txt")
		got := stripDataRoot(dbPath, prefix)
		if got != "file.txt" {
			t.Errorf("stripDataRoot(%q, %q) = %q, want %q", dbPath, prefix, got, "file.txt")
		}
	})

	t.Run("no match returns path as-is", func(t *testing.T) {
		got := stripDataRoot("/completely/different/path.bin", "/srv/data/")
		if got != "/completely/different/path.bin" {
			t.Errorf("stripDataRoot = %q, want original path", got)
		}
	})
}

func TestLocalListenAddr(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"0.0.0.0:8081", "127.0.0.1:8081"},
		{":8081", "127.0.0.1:8081"},
		{"127.0.0.1:9090", "127.0.0.1:9090"},
		{"192.0.2.10:8081", "127.0.0.1:8081"},
	}
	for _, tt := range tests {
		if got := localListenAddr(tt.in); got != tt.want {
			t.Errorf("localListenAddr(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestNormalizeForceRescanDirs(t *testing.T) {
	root := t.TempDir()
	abs := filepath.Join(root, "bad", "pkg")
	var dirs stringListFlag
	if err := dirs.Set(abs); err != nil {
		t.Fatal(err)
	}
	if err := dirs.Set("good/pkg,unknown/feed"); err != nil {
		t.Fatal(err)
	}
	got, err := normalizeForceRescanDirs(root, dirs)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bad/pkg", "good/pkg", "unknown/feed"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("normalizeForceRescanDirs = %v, want %v", got, want)
	}
	if _, err := normalizeForceRescanDirs(root, []string{filepath.Dir(root)}); err == nil {
		t.Fatal("normalizeForceRescanDirs outside root succeeded, want error")
	}
	// Absolute paths outside root no longer get silently "fixed" via a
	// /data/ marker — they're a hard error.
	if _, err := normalizeForceRescanDirs(root, []string{"/moved/archive/data/bad/moved"}); err == nil {
		t.Fatal("normalizeForceRescanDirs with out-of-root absolute path succeeded, want error")
	}
}

// TestFillSampleProvenance covers the name-anchored version split: when the
// forager path supplies the package name, the version must be derived by
// anchoring on that name, not by ParseFilename's joint name/version guess —
// which absorbs digit-bearing name segments into the version
// ("@kl-starfish-test-01-1.0.0.tgz" → "01-1.0.0", shipped to socket.dev as a
// purl that matches nothing).
func TestFillSampleProvenance(t *testing.T) {
	tests := []struct {
		name        string
		prov        pathProvenance
		filename    string
		wantPkg     string
		wantVersion string
	}{
		{
			name:        "digit-bearing scoped name anchors the version",
			prov:        pathProvenance{ecosystem: "javascript", pkg: "@kl-starfish/test-01"},
			filename:    "@kl-starfish-test-01-1.0.0.tgz",
			wantPkg:     "@kl-starfish/test-01",
			wantVersion: "1.0.0",
		},
		{
			name:        "plain name: anchored and joint splits agree",
			prov:        pathProvenance{ecosystem: "javascript", pkg: "lodash"},
			filename:    "lodash-4.17.21.tgz",
			wantPkg:     "lodash",
			wantVersion: "4.17.21",
		},
		{
			name:        "no path name: joint parse supplies both",
			prov:        pathProvenance{ecosystem: "javascript"},
			filename:    "lodash-4.17.21.tgz",
			wantPkg:     "lodash",
			wantVersion: "4.17.21",
		},
		{
			name:        "path name that fails anchoring falls back to joint parse",
			prov:        pathProvenance{ecosystem: "javascript", pkg: "renamed-on-disk"},
			filename:    "lodash-4.17.21.tgz",
			wantPkg:     "renamed-on-disk",
			wantVersion: "4.17.21",
		},
		{
			name:        "path version wins over any filename parse",
			prov:        pathProvenance{ecosystem: "javascript", pkg: "lodash", version: "9.9.9"},
			filename:    "lodash-4.17.21.tgz",
			wantPkg:     "lodash",
			wantVersion: "9.9.9",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &hopper.Sample{}
			fillSampleProvenance(s, tt.prov, tt.filename)
			if s.Package != tt.wantPkg || s.Version != tt.wantVersion {
				t.Errorf("fillSampleProvenance(%q) = (%q, %q), want (%q, %q)",
					tt.filename, s.Package, s.Version, tt.wantPkg, tt.wantVersion)
			}
		})
	}
}

func TestIsForagerTemp(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		// The real orphan that reached the catalog as a 511KB "sample".
		{".forager-3f96d1bb35fe11bd9825e665e8cbe24d.tmp", true},
		{".forager-00000000000000000000000000000000.tmp", true},
		{".forager-3f96d1bb35fe11bd9825e665e8cbe24d", false},      // no suffix
		{"forager-3f96d1bb35fe11bd9825e665e8cbe24d.tmp", false},   // no dot prefix
		{".forager-3F96D1BB35FE11BD9825E665E8CBE24D.tmp", false},  // uppercase
		{".forager-abc.tmp", false},                               // wrong length
		{".forager-3f96d1bb35fe11bd9825e665e8cbe24dd.tmp", false}, // too long
		{".forager-3f96d1bb35fe11bd9825e665e8cbe24z.tmp", false},  // non-hex
		// Real evidence that must never be mistaken for a temporary.
		{"@hyclaw-cli-darwin-arm64-1.0.37.tgz", false},
		{".tmp", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isForagerTemp(tt.name); got != tt.want {
			t.Errorf("isForagerTemp(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestFillSampleProvenanceWheel is the walk-path twin of
// TestUploadSampleWheelIdentity: the same wheel reached through the directory
// walk, with and without an ecosystem in its path. VersionForName ran first
// here too, and its hyphen-tolerant version shape kept the compatibility tags.
func TestFillSampleProvenanceWheel(t *testing.T) {
	for _, tc := range []struct {
		name                string
		prov                pathProvenance
		file                string
		wantPURL, wantVer   string
		wantPkg, wantEcoSys string
	}{
		{
			"unknown tree",
			pathProvenance{},
			"memoryos-2.0.34-py3-none-any.whl",
			"pkg:pypi/memoryos", "2.0.34", "memoryos", "python",
		},
		{
			"python path with name",
			pathProvenance{ecosystem: "python", pkg: "memoryos"},
			"memoryos-2.0.34-py3-none-any.whl",
			"pkg:pypi/memoryos", "2.0.34", "memoryos", "python",
		},
		{
			"build tag",
			pathProvenance{ecosystem: "pypi", pkg: "memoryos"},
			"memoryos-2.0.34-2-py3-none-any.whl",
			"pkg:pypi/memoryos", "2.0.34", "memoryos", "python",
		},
		// A coordinate-tier path already named the identity; it stays.
		{
			"coordinate path wins",
			pathProvenance{purl: "pkg:pypi/memoryos@2.0.34"},
			"memoryos-2.0.34-py3-none-any.whl",
			"pkg:pypi/memoryos", "2.0.34", "memoryos", "python",
		},
		// A path that says this is some other ecosystem is not overruled by a
		// suffix: version is still split by the wheel rule, identity is left alone.
		{
			"foreign ecosystem",
			pathProvenance{ecosystem: "javascript"},
			"memoryos-2.0.34-py3-none-any.whl",
			"", "2.0.34", "memoryos", "javascript",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &hopper.Sample{}
			fillSampleProvenance(s, tc.prov, tc.file)
			if s.PURLBase != tc.wantPURL || s.Version != tc.wantVer || s.Package != tc.wantPkg || s.Ecosystem != tc.wantEcoSys {
				t.Errorf("fillSampleProvenance(%q) = (purl %q, ver %q, pkg %q, eco %q), want (%q, %q, %q, %q)",
					tc.file, s.PURLBase, s.Version, s.Package, s.Ecosystem,
					tc.wantPURL, tc.wantVer, tc.wantPkg, tc.wantEcoSys)
			}
		})
	}
}

func TestLoadDirWithCache(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()

	api, _ := walkAPI(t)

	cachePath := filepath.Join(t.TempDir(), "cache.db")
	cache, err := openHashCache(ctx, cachePath)
	if err != nil {
		t.Fatal(err)
	}
	defer cache.close(ctx)

	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "sample.bin"), []byte("sample content!!"))

	// First load: cache miss, hashes file.
	s1 := &loadProgress{}
	s1.analyzeDurationMin.Store(math.MaxInt64)
	n1 := loadAll(ctx, func() {}, nil, newWorkerTracker(), api, cache, []struct{ dir, label string }{{dir, "bad"}}, "test", 1, false, 0, "", nil, 0, false, false)
	if n1 != 1 {
		t.Errorf("first load = %d, want 1", n1)
	}

	// Second load: cache hit, same hash → duplicate skipped.
	s2 := &loadProgress{}
	s2.analyzeDurationMin.Store(math.MaxInt64)
	n2 := loadAll(ctx, func() {}, nil, newWorkerTracker(), api, cache, []struct{ dir, label string }{{dir, "bad"}}, "test", 1, false, 0, "", nil, 0, false, false)
	if n2 != 1 { // 1 total (0 inserted + 1 skipped)
		t.Errorf("second load = %d, want 1", n2)
	}
}

// TestLoadRehabilitatesAfterMarkerRemoved exercises the full load path twice:
// a good/ file with a .BAD marker is flipped to bad and quarantined
// (skip=misclassified), then the same content is re-observed in bad/ with no
// marker, which must rehabilitate it into a clean bad training sample.
func TestLoadRehabilitatesAfterMarkerRemoved(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()
	api, db := walkAPI(t)

	content := []byte("identical payload observed across two pools!")

	// Phase 1: good/ file carrying a .BAD marker → flips to bad, quarantined.
	goodDir := t.TempDir()
	mustWriteFile(t, filepath.Join(goodDir, "x.bin"), content)
	mustWriteFile(t, filepath.Join(goodDir, "._x.bin.BAD"), nil)
	loadAll(ctx, func() {}, nil, newWorkerTracker(), api, nil, []struct{ dir, label string }{{goodDir, "good"}}, "test", 1, false, 0, "", nil, 0, false, false)

	flipped, err := db.SamplesByLabel(ctx, "bad", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(flipped) != 1 {
		t.Fatalf("after marker flip: got %d bad samples, want 1", len(flipped))
	}
	if flipped[0].LabelSource != "marker" {
		t.Fatalf("after marker flip: source=%q, want marker", flipped[0].LabelSource)
	}
	sha := flipped[0].SHA256

	// Phase 2: same content now in bad/ with no marker → rehabilitate.
	badDir := t.TempDir()
	mustWriteFile(t, filepath.Join(badDir, "x.bin"), content)
	loadAll(ctx, func() {}, nil, newWorkerTracker(), api, nil, []struct{ dir, label string }{{badDir, "bad"}}, "test", 1, false, 0, "", nil, 0, false, false)

	got, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatal(err)
	}
	if got.Label != "bad" || got.LabelSource != "test" {
		t.Errorf("after rehabilitation: label=%q source=%q, want bad/test", got.Label, got.LabelSource)
	}
}

// TestLoadDirReadsVendorSidecar verifies the walk reads a vendor binary's
// sibling sidecar to fill url/feed on the row (the path supplies only
// domain/ecosystem), so vendor provenance is recovered even without forager
// direct-insert.
func TestLoadDirReadsVendorSidecar(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()

	api, db := walkAPI(t)

	dir := t.TempDir()
	host := filepath.Join(dir, "good", "foraged", "vendor", "owasp-amass.github.io")
	mustMkdirAll(t, host)
	content := []byte("real amass release binary content bytes")
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	mustWriteFile(t, filepath.Join(host, sha+"-amass_Linux_amd64.zip"), content)
	url := "https://github.com/owasp-amass/amass/releases/download/v4.2.0/amass_Linux_amd64.zip"
	mustWriteFile(t, filepath.Join(host, "."+sha+".sidecar.json"),
		fmt.Appendf(nil, `{"fetch_url":%q,"source":"amass","hostname":"owasp-amass.github.io"}`, url))

	loadAll(ctx, func() {}, nil, newWorkerTracker(), api, nil, []struct{ dir, label string }{{dir, "good"}}, "forager", 1, false, 0, "", nil, 0, false, false)

	got, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatalf("SampleBySHA256: %v", err)
	}
	if got == nil {
		t.Fatal("vendor binary not inserted")
	}
	if got.URL != url {
		t.Errorf("URL = %q, want %q (from sidecar)", got.URL, url)
	}
	if got.Feed != "amass" {
		t.Errorf("Feed = %q, want amass (from sidecar)", got.Feed)
	}
	if got.Source != "forager" {
		t.Errorf("Source = %q, want forager", got.Source)
	}
}

// TestLoadDirSkipsForagerSidecars verifies the load walk ingests the vendor
// binary but never the forager metadata sidecars beside it — both the current
// hidden ".<sha>.sidecar.json" form and the legacy bare "<sha>.json" form.
func TestLoadDirSkipsForagerSidecars(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()

	api, db := walkAPI(t)

	binSHA := strings.Repeat("a", 64)
	otherSHA := strings.Repeat("b", 64)
	dir := t.TempDir()
	host := filepath.Join(dir, "owasp-amass.github.io")
	mustMkdirAll(t, host)
	mustWriteFile(t, filepath.Join(host, binSHA+"-amass_Linux_amd64.zip"), []byte("real amass release binary bytes"))
	mustWriteFile(t, filepath.Join(host, "."+binSHA+".sidecar.json"), []byte(`{"fetch_url":"https://example/x"}`))
	mustWriteFile(t, filepath.Join(host, otherSHA+".json"), []byte(`{"fetch_url":"https://example/y"}`))

	n := loadAll(ctx, func() {}, nil, newWorkerTracker(), api, nil, []struct{ dir, label string }{{dir, "good"}}, "forager", 1, false, 0, "", nil, 0, false, false)
	if n != 1 {
		t.Errorf("loadAll returned %d, want 1 (only the binary, sidecars skipped)", n)
	}

	samples, err := db.SamplesByLabel(ctx, "good", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 1 {
		t.Fatalf("expected 1 good sample, got %d", len(samples))
	}
	if strings.HasSuffix(samples[0].Path, ".json") {
		t.Errorf("a sidecar .json was ingested as a sample: %q", samples[0].Path)
	}
}

func TestLoadDirMarkers(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()

	api, db := walkAPI(t)

	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "malware.bin"), []byte("malicious payload!"))
	mustWriteFile(t, filepath.Join(dir, "._malware.bin.BENIGN"), nil)

	sm := &loadProgress{}
	sm.analyzeDurationMin.Store(math.MaxInt64)
	loadAll(ctx, func() {}, nil, newWorkerTracker(), api, nil, []struct{ dir, label string }{{dir, "bad"}}, "test", 1, false, 0, "", nil, 0, false, false)

	// The sample should be flipped to "good", by the marker.
	samples, err := db.SamplesByLabel(ctx, "good", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 1 {
		t.Fatalf("expected 1 good sample, got %d", len(samples))
	}
	if samples[0].LabelSource != "marker" {
		t.Errorf("label source = %q, want marker", samples[0].LabelSource)
	}
}

func TestLoadDir(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()

	// Set up a temp SQLite DB.
	api, db := walkAPI(t)

	// Create sample files.
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "malware1.bin"), []byte("malicious payload one"))
	mustWriteFile(t, filepath.Join(dir, "malware2.bin"), []byte("malicious payload two"))
	mustWriteFile(t, filepath.Join(dir, "tiny"), []byte("x"))
	mustMkdirAll(t, filepath.Join(dir, ".git"))
	mustWriteFile(t, filepath.Join(dir, ".git", "HEAD"), []byte("ref: refs/heads/main"))

	shared := &loadProgress{}
	shared.analyzeDurationMin.Store(math.MaxInt64)
	n := loadAll(ctx, func() {}, nil, newWorkerTracker(), api, nil, []struct{ dir, label string }{{dir, "bad"}}, "test", 2, false, 0, "", nil, 0, false, false)
	// 2 valid files inserted (tiny skipped, .git skipped)
	if n != 2 {
		t.Errorf("loadAll returned %d, want 2", n)
	}

	counts, err := db.CountByLabel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts["bad"] != 2 {
		t.Errorf("bad count = %d, want 2", counts["bad"])
	}
}

// TestLoadAllPauseWalk pins the --pause-walk contract: with the flag set,
// loadAll serves (and returns promptly in one-shot mode) without walking —
// files sitting in the corpus directory are neither hashed nor inserted. The
// flag exists for maintenance windows where hopper must stay up to run its
// background index migration while shedding all walk-driven database load, so
// an accidental walk here would defeat the flag exactly when it matters most.
func TestLoadAllPauseWalk(t *testing.T) {
	ctx := t.Context()

	api, db := walkAPI(t)

	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "malware1.bin"), []byte("malicious payload one"))
	mustWriteFile(t, filepath.Join(dir, "malware2.bin"), []byte("malicious payload two"))

	n := loadAll(ctx, func() {}, nil, newWorkerTracker(), api, nil,
		[]struct{ dir, label string }{{dir, "bad"}}, "test", 1, false, 0, "", nil, 0, true, false)
	if n != 0 {
		t.Errorf("loadAll with pauseWalk inserted %d samples, want 0", n)
	}
	byLabel, err := db.CountByLabel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if total := byLabel["bad"] + byLabel["good"] + byLabel["unknown"]; total != 0 {
		t.Errorf("pauseWalk load left %d samples in the DB, want 0 (%v)", total, byLabel)
	}
}

// A batch postdoc cannot classify is skipped, not fatal: reconciliation still
// runs and retires a file that is really gone.
func TestLoadReconcilesPastClassifyFailure(t *testing.T) {
	ctx := t.Context()
	api, db := walkAPI(t)

	root := t.TempDir()
	good := filepath.Join(root, "good")
	if err := os.Mkdir(good, 0o755); err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a", 64)
	if err := db.InsertSample(ctx, &hopper.Sample{SHA256: sha, Path: "good/gone.bin", Label: "good"}); err != nil {
		t.Fatal(err)
	}

	// A file the cache does not know, which postdoc then fails to classify.
	mustWriteFile(t, filepath.Join(good, "new.bin"), []byte("an unclassified sample"))
	original := classifyFiles
	classifyFiles = func(context.Context, []string) (map[string]string, error) {
		return nil, errors.New("injected classify failure")
	}
	t.Cleanup(func() { classifyFiles = original })

	loadAll(ctx, func() {}, nil, newWorkerTracker(), api, nil,
		[]struct{ dir, label string }{{good, "good"}},
		"test", 1, false, 0, "", nil, 0, false, false)
	got, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatal(err)
	}
	if got.Path != "" {
		t.Fatalf("path = %q after a skipped classify batch, want it retired: reconcile must still run", got.Path)
	}
}

// TestLoadDirAttributesIncomingCorpus walks a corpus sample the way forager
// leaves it — bytes and a .forage.json under incoming/forager, no direct
// insert — and expects the row to carry the feed and url a direct insert of
// the same sidecar would.
func TestLoadDirAttributesIncomingCorpus(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()

	api, db := walkAPI(t)

	dir := t.TempDir()
	content := []byte("virussign daily zip member bytes")
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	leaf := filepath.Join(dir, "incoming", "forager", "_unknown", "virussign.com", "virussign", sha)
	mustMkdirAll(t, leaf)
	artifact := filepath.Join(leaf, "virussign.com_f8c6.vir")
	mustWriteFile(t, artifact, content)
	url := "http://samples.virussign.com/samples/virussign.com_20260904_LimitedFree.zip"
	mustWriteFile(t, artifact+sidecarSuffix, fmt.Appendf(nil,
		`{"schema_version":"1.0","artifact":{"filename":"virussign.com_f8c6.vir","sha256":%q},`+
			`"fetch":{"at":"2026-09-04T16:52:38Z","url":%q,"category":"bad","collector":"forager"},`+
			`"feed":{"source_id":"virussign","format":"virussign.v1","url":%q,"at":"2026-09-04T05:07:50Z","status":"complete"}}`,
		sha, url, url))

	loadAll(ctx, func() {}, nil, newWorkerTracker(), api, nil, []struct{ dir, label string }{{dir, "unknown"}}, "fs", 1, false, 0, "", nil, 0, false, false)

	got, err := db.SampleBySHA256(ctx, sha)
	if err != nil {
		t.Fatalf("SampleBySHA256: %v", err)
	}
	if got == nil {
		t.Fatal("corpus sample not inserted")
	}
	if got.Feed != "virussign" || got.URL != url {
		t.Errorf("feed/url = %q/%q, want virussign/%s", got.Feed, got.URL, url)
	}
}

// loadSchema names a fresh verdict schema in the test database for cmdLoad to
// create, dropped afterwards.
func loadSchema(t *testing.T) (dsn, schema string) {
	t.Helper()
	dsn = strings.TrimSpace(os.Getenv("HOPPER_TEST_PG_DSN"))
	if dsn == "" {
		t.Skip("HOPPER_TEST_PG_DSN not set (a disposable Postgres database)")
	}
	if strings.Contains(dsn, "hopper-db") {
		t.Fatal("HOPPER_TEST_PG_DSN names the production host; these tests write data")
	}
	schema = testSchema("load")
	t.Cleanup(func() {
		ctx := context.WithoutCancel(t.Context())
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Errorf("drop schema: %v", err)
			return
		}
		defer conn.Close(ctx) //nolint:errcheck // test teardown
		if _, err := conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})
	return dsn, schema
}

// seededCatalog creates the verdict tables in schema, for a test to seed
// before cmdLoad runs.
func seededCatalog(t *testing.T, dsn, schema string) catalog {
	t.Helper()
	st, pool, err := openStore(t.Context(), dsn, schema, 2)
	if err != nil {
		t.Fatal(err)
	}
	return catalog{t: t, st: st, pool: pool}
}

// loadedCatalog reads what cmdLoad recorded in schema.
func loadedCatalog(t *testing.T, dsn, schema string) catalog {
	t.Helper()
	st, pool, err := openExistingStore(t.Context(), dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return catalog{t: t, st: st, pool: pool}
}

func TestCmdLoadBothDirs(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()
	dsn, schema := loadSchema(t)
	badDir := t.TempDir()
	goodDir := t.TempDir()
	mustWriteFile(t, filepath.Join(badDir, "evil.bin"), []byte("malicious payload!"))
	mustWriteFile(t, filepath.Join(goodDir, "safe.bin"), []byte("harmless content!"))

	data := t.TempDir()
	mustMkdir(t, filepath.Join(data, "bad"))
	mustMkdir(t, filepath.Join(data, "good"))
	mustRename(t, filepath.Join(badDir, "evil.bin"), filepath.Join(data, "bad", "evil.bin"))
	mustRename(t, filepath.Join(goodDir, "safe.bin"), filepath.Join(data, "good", "safe.bin"))

	withArgs([]string{"hopper", "load", "-db", dsn, "-store", schema, "-data", data, "-workers", "1", "-postdoc", "", "-cleave", "cleave", "-pprof-addr", "", "-dashboard-addr", "", "-api-addr", ""}, func() {
		if err := cmdLoad(ctx); err != nil {
			t.Fatal(err)
		}
	})

	db := loadedCatalog(t, dsn, schema)
	counts, err := db.CountByLabel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts["bad"] != 1 {
		t.Errorf("bad = %d, want 1", counts["bad"])
	}
	if counts["good"] != 1 {
		t.Errorf("good = %d, want 1", counts["good"])
	}
}

// --remote-only neither walks the corpus nor starts the worker --postdoc names.
func TestCmdLoadRemoteOnly(t *testing.T) {
	ctx := t.Context()
	dsn, schema := loadSchema(t)
	data := t.TempDir()
	mustMkdir(t, filepath.Join(data, "bad"))
	mustWriteFile(t, filepath.Join(data, "bad", "evil.bin"), []byte("malicious payload!"))
	ran := filepath.Join(t.TempDir(), "ran")
	postdoc := filepath.Join(t.TempDir(), "postdoc")
	if err := os.WriteFile(postdoc, []byte("#!/bin/sh\ntouch '"+ran+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := postdocBinary
	t.Cleanup(func() { postdocBinary = old })

	args := []string{
		"hopper", "load", "-db", dsn, "-store", schema, "-data", data, "-postdoc", postdoc,
		"-pprof-addr", "", "-dashboard-addr", "", "-api-addr", "", "-no-cache", "-remote-only",
	}
	// With no API and no local worker there is nothing to stay up for, so this
	// returns; a started worker would keep it running.
	withArgs(args, func() {
		if err := cmdLoad(ctx); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := os.Stat(ran); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("postdoc ran under --remote-only (stat: %v)", err)
	}
	if postdocBinary != postdoc {
		t.Errorf("postdocBinary = %q, want %q for classifying placed files", postdocBinary, postdoc)
	}
	counts, err := loadedCatalog(t, dsn, schema).CountByLabel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts["bad"] != 0 {
		t.Errorf("bad = %d, want 0: the corpus was walked", counts["bad"])
	}

	withArgs(append(args, "-force-walk"), func() {
		if err := cmdLoad(ctx); err == nil {
			t.Error("--remote-only with --force-walk was accepted")
		}
	})
}

func TestCmdLoadReviewedPools(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()
	root := t.TempDir()
	dsn, schema := loadSchema(t)
	for _, pool := range []string{"inconclusive", "dual-use", "purgatory"} {
		mustMkdirAll(t, filepath.Join(root, pool, "datasets"))
		mustWriteFile(t, filepath.Join(root, pool, "datasets", "sample.bin"), []byte("reviewed sample from "+pool))
	}
	withArgs([]string{
		"hopper", "load", "-db", dsn, "-store", schema, "-data", root,
		"-postdoc", "", "-cleave", "unused-test-cleave", "-dashboard-addr", "", "-api-addr", "", "-no-cache",
	}, func() {
		if err := cmdLoad(ctx); err != nil {
			t.Fatal(err)
		}
	})
	db := loadedCatalog(t, dsn, schema)
	counts, err := db.CountByLabel(ctx)
	if err != nil || counts["inconclusive"] != 2 || counts["dual-use"] != 1 || counts["purgatory"] != 0 {
		t.Fatalf("loaded reviewed labels: %+v, %v", counts, err)
	}
}

func TestCmdLoadIncoming(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()
	dsn, schema := loadSchema(t)
	data := t.TempDir()
	mustMkdir(t, filepath.Join(data, "incoming"))
	mustMkdir(t, filepath.Join(data, "incoming", "bad"))
	mustMkdir(t, filepath.Join(data, "incoming", "bad", "foraged"))
	mustWriteFile(t, filepath.Join(data, "incoming", "bad", "foraged", "fresh.bin"), []byte("new sample bytes"))

	withArgs([]string{"hopper", "load", "-db", dsn, "-store", schema, "-data", data, "-workers", "1", "-postdoc", "", "-cleave", "cleave", "-pprof-addr", "", "-dashboard-addr", "", "-api-addr", "", "-no-cache"}, func() {
		if err := cmdLoad(ctx); err != nil {
			t.Fatal(err)
		}
	})

	db := loadedCatalog(t, dsn, schema)
	samples, err := db.SamplesByLabel(ctx, "unknown", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 1 || !strings.HasPrefix(filepath.ToSlash(samples[0].Path), "incoming/bad/foraged/") {
		t.Fatalf("incoming samples = %+v", samples)
	}
}

func TestCmdLoadIntegration(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()
	dsn, schema := loadSchema(t)
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "sample1.bin"), []byte("malicious content!"))
	mustWriteFile(t, filepath.Join(dir, "sample2.bin"), []byte("another evil file!"))

	data := t.TempDir()
	mustMkdir(t, filepath.Join(data, "bad"))
	mustRename(t, dir, filepath.Join(data, "bad", "test"))
	withArgs([]string{"hopper", "load", "-db", dsn, "-store", schema, "-data", data, "-workers", "2", "-postdoc", "", "-cleave", "cleave", "-pprof-addr", "", "-dashboard-addr", "", "-api-addr", ""}, func() {
		if err := cmdLoad(ctx); err != nil {
			t.Fatal(err)
		}
	})

	db := loadedCatalog(t, dsn, schema)
	counts, err := db.CountByLabel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts["bad"] != 2 {
		t.Errorf("bad count = %d, want 2", counts["bad"])
	}
	samples, err := db.SamplesByLabel(ctx, "bad", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range samples {
		if filepath.IsAbs(s.Path) {
			t.Fatalf("stored path %q is absolute, want relative", s.Path)
		}
		if !strings.HasPrefix(filepath.ToSlash(s.Path), "bad/test/") {
			t.Fatalf("stored path %q, want under bad/test/", s.Path)
		}
	}
}

func TestCmdLoadGood(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()
	dsn, schema := loadSchema(t)
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "benign.bin"), []byte("harmless content!"))

	data := t.TempDir()
	mustMkdir(t, filepath.Join(data, "good"))
	mustRename(t, dir, filepath.Join(data, "good", "test"))
	withArgs([]string{"hopper", "load", "-db", dsn, "-store", schema, "-data", data, "-workers", "1", "-postdoc", "", "-cleave", "cleave", "-pprof-addr", "", "-dashboard-addr", "", "-api-addr", "", "-no-cache"}, func() {
		if err := cmdLoad(ctx); err != nil {
			t.Fatal(err)
		}
	})

	db := loadedCatalog(t, dsn, schema)
	counts, err := db.CountByLabel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts["good"] != 1 {
		t.Errorf("good count = %d, want 1", counts["good"])
	}
}

func TestCmdLoadHarvestMetadata(t *testing.T) {
	useTestClassifier(t)
	ctx := t.Context()
	dsn, schema := loadSchema(t)
	data := t.TempDir()

	badBytes := []byte("malicious package content")
	badSum := sha256.Sum256(badBytes)
	badSHA := hex.EncodeToString(badSum[:])
	badPath := filepath.Join(data, "bad", "harvest", "opensourcemalware", "pypi", "evil.whl")
	mustMkdirAll(t, filepath.Dir(badPath))
	mustWriteFile(t, badPath, badBytes)
	db := seededCatalog(t, dsn, schema)
	if err := db.InsertSample(ctx, &hopper.Sample{
		SHA256:      badSHA,
		Source:      "harvest",
		Filename:    "evil.whl",
		Label:       "bad",
		LabelSource: "harvest",
		Path:        "bad/old/evil.whl",
	}); err != nil {
		t.Fatal(err)
	}
	db.pool.Close()

	goodBytes := []byte("benign package content")
	goodSum := sha256.Sum256(goodBytes)
	goodSHA := hex.EncodeToString(goodSum[:])
	goodPath := filepath.Join(data, "good", "harvest", "npm", "safe.tgz")
	mustMkdirAll(t, filepath.Dir(goodPath))
	mustWriteFile(t, goodPath, goodBytes)

	withArgs([]string{"hopper", "load", "-db", dsn, "-store", schema, "-data", data, "-workers", "2", "-postdoc", "", "-cleave", "cleave", "-pprof-addr", "", "-dashboard-addr", "", "-api-addr", ""}, func() {
		if err := cmdLoad(ctx); err != nil {
			t.Fatal(err)
		}
	})

	db = loadedCatalog(t, dsn, schema)
	bad, err := db.SampleBySHA256(ctx, badSHA)
	if err != nil {
		t.Fatal(err)
	}
	if bad.Feed != "opensourcemalware" {
		t.Fatalf("bad metadata feed = %q, want opensourcemalware", bad.Feed)
	}
	good, err := db.SampleBySHA256(ctx, goodSHA)
	if err != nil {
		t.Fatal(err)
	}
	if good.Feed != "" {
		t.Fatalf("good metadata feed = %q, want none", good.Feed)
	}
}
