package hopper

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"
)

func TestIsCompressedTar(t *testing.T) {
	compressed := []string{"tar.gz", "tgz", "tar.xz", "txz", "tar.zst", "tar.bz2", "TAR.XZ", " tar.gz "}
	for _, ft := range compressed {
		if !IsCompressedTar(ft) {
			t.Errorf("IsCompressedTar(%q) = false, want true", ft)
		}
	}
	for _, ft := range []string{"tar", "zip", "7z", "rpm", "deb", "jar", ""} {
		if IsCompressedTar(ft) {
			t.Errorf("IsCompressedTar(%q) = true, want false", ft)
		}
	}
}

// xzTar builds a tar of contents wrapped in xz — the non-seekable shape the
// extract cache exists to decompress once.
func xzTar(t *testing.T, contents map[string]string) []byte {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for name, body := range contents {
		if err := tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(body)), Mode: 0o644}); err != nil {
			t.Fatalf("tar header %q: %v", name, err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("tar write %q: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	var out bytes.Buffer
	xw, err := xz.NewWriter(&out)
	if err != nil {
		t.Fatalf("xz writer: %v", err)
	}
	if _, err := xw.Write(raw.Bytes()); err != nil {
		t.Fatalf("xz write: %v", err)
	}
	if err := xw.Close(); err != nil {
		t.Fatalf("xz close: %v", err)
	}
	return out.Bytes()
}

func TestDecompressTarRejectsNonCompressedTar(t *testing.T) {
	if _, err := DecompressTar(bytes.NewReader([]byte("PK\x03\x04")), 4, "zip", -1, io.Discard); !errors.Is(err, ErrUnsupportedArchive) {
		t.Errorf("DecompressTar(zip) = %v, want ErrUnsupportedArchive", err)
	}
}

func TestDecompressTarEnforcesCap(t *testing.T) {
	archive := xzTar(t, map[string]string{"big.txt": "0123456789ABCDEF"})
	// The decompressed tar is at least 512 (header) + 16 (body) bytes; a tiny cap
	// must trip ErrArchiveMemberTooLarge so the caller falls back to streaming.
	_, err := DecompressTar(bytes.NewReader(archive), int64(len(archive)), "tar.xz", 8, io.Discard)
	if !errors.Is(err, ErrArchiveMemberTooLarge) {
		t.Errorf("DecompressTar with small cap = %v, want ErrArchiveMemberTooLarge", err)
	}
}

func TestArchivePathMatches(t *testing.T) {
	tests := []struct {
		header, want string
		match        bool
	}{
		{"package/index.js", "package/index.js", true},
		{"package/index.js", "index.js", true}, // one level stripped
		{"./README.md", "README.md", true},
		{"a/b/c.txt", "b/c.txt", true},
		{"a/b/c.txt", "c.txt", false}, // only one level stripped
		{"index.js", "index.js", true},
		{"index.js", "package/index.js", false},
		{"/man3/RRD::Simple.3.gz", "man3/RRD%3A%3ASimple.3.gz", true}, // escaped by cleave
		{"lib/50%.txt", "50%25.txt", true},
		{"50%.txt", "50%.txt", true},
		{"a:b", "a%253Ab", false}, // the escaped form of "a%3Ab"
	}
	for _, tc := range tests {
		if got := archivePathMatches(tc.header, tc.want); got != tc.match {
			t.Errorf("archivePathMatches(%q, %q) = %v, want %v", tc.header, tc.want, got, tc.match)
		}
	}
}

// TestStreamCpioMemberRejectsHugeName guards the bound on the attacker-
// controlled newc name-size field: without it, a crafted header forces a
// multi-gigabyte make([]byte). The check must reject before allocating.
func TestStreamCpioMemberRejectsHugeName(t *testing.T) {
	hdr := make([]byte, 110)
	for i := range hdr {
		hdr[i] = '0'
	}
	copy(hdr[0:6], cpioNewcMagic)
	copy(hdr[94:102], "ffffffff") // namesize field (k=11): ~4 GiB

	err := streamCpioMember(bytes.NewReader(hdr), "anything", -1, func(int64) {}, io.Discard)
	if err == nil {
		t.Fatal("expected error for implausible cpio name size, got nil")
	}
	if !strings.Contains(err.Error(), "name size") {
		t.Fatalf("expected name-size rejection, got: %v", err)
	}
}

// TestStreamArchiveMemberStoredFile streams a stored (uncompressed) zip member
// straight from an *os.File — the sendfile fast path — and verifies the bytes,
// the Content-Length signalled via setLen, and that the whole archive is never
// materialised by the caller.
func TestStreamArchiveMemberStoredFile(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	// zip.Store leaves the member as raw bytes, exercising the DataOffset path.
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "pkg/data.bin", Method: zip.Store})
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	want := bytes.Repeat([]byte("payload-"), 4096) // 32 KiB, larger than a copy buffer
	if _, err := w.Write(want); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}

	path := filepath.Join(t.TempDir(), "a.zip")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write archive: %v", err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open archive: %v", err)
	}
	defer f.Close() //nolint:errcheck // test cleanup
	stat, err := f.Stat()
	if err != nil {
		t.Fatalf("stat archive: %v", err)
	}

	var out bytes.Buffer
	lenCalls, gotLen := 0, int64(-1)
	err = StreamArchiveMember(f, stat.Size(), "zip", "data.bin", 1<<20, func(n int64) {
		lenCalls++
		gotLen = n
	}, &out)
	if err != nil {
		t.Fatalf("stream data.bin: %v", err)
	}
	if lenCalls != 1 {
		t.Errorf("setLen called %d times, want 1", lenCalls)
	}
	if gotLen != int64(len(want)) {
		t.Errorf("setLen size = %d, want %d", gotLen, len(want))
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Errorf("streamed %d bytes, want %d", out.Len(), len(want))
	}
}

// TestStreamArchiveMemberErrors checks the typed sentinels and that setLen is
// never called on a pre-write error (so an HTTP caller can still pick a status).
func TestStreamArchiveMemberErrors(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("only.txt")
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := w.Write(bytes.Repeat([]byte("A"), 512)); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	src := bytes.NewReader(buf.Bytes())
	size := int64(buf.Len())

	mustNotSetLen := func(int64) { t.Error("setLen called on a pre-write error") }

	if err := StreamArchiveMember(src, size, "zip", "missing.txt", 1<<20, mustNotSetLen, io.Discard); !errors.Is(err, ErrArchiveMemberNotFound) {
		t.Errorf("missing member: got %v, want ErrArchiveMemberNotFound", err)
	}
	if err := StreamArchiveMember(src, size, "zip", "only.txt", 100, mustNotSetLen, io.Discard); !errors.Is(err, ErrArchiveMemberTooLarge) {
		t.Errorf("oversize member: got %v, want ErrArchiveMemberTooLarge", err)
	}
	rar := []byte("Rar!\x1a\x07\x01\x00")
	if err := StreamArchiveMember(bytes.NewReader(rar), int64(len(rar)), "rar", "only.txt", 1<<20, mustNotSetLen, io.Discard); !errors.Is(err, ErrUnsupportedArchive) {
		t.Errorf("rar: got %v, want ErrUnsupportedArchive", err)
	}
}

// extractMember buffers one archive member through StreamArchiveMember.
func extractMember(archive []byte, fileType, innerPath string, maxBytes int64) ([]byte, error) {
	var buf bytes.Buffer
	err := StreamArchiveMember(bytes.NewReader(archive), int64(len(archive)), fileType, innerPath, maxBytes, func(n int64) {
		buf.Grow(int(n))
	}, &buf)
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func TestDecompressTar(t *testing.T) {
	contents := map[string]string{
		"a/first.txt":  "hello\n",
		"a/second.txt": "world\n",
	}
	archive := xzTar(t, contents)
	src := bytes.NewReader(archive)

	var out bytes.Buffer
	n, err := DecompressTar(src, int64(len(archive)), "tar.xz", -1, &out)
	if err != nil {
		t.Fatalf("DecompressTar: %v", err)
	}
	if n != int64(out.Len()) {
		t.Fatalf("returned n=%d but wrote %d bytes", n, out.Len())
	}
	// The decompressed bytes are a plain tar: every member must extract from it.
	for name, body := range contents {
		got, err := extractMember(out.Bytes(), "tar", name, 1<<20)
		if err != nil {
			t.Fatalf("extract %q from decompressed tar: %v", name, err)
		}
		if string(got) != body {
			t.Errorf("%q = %q, want %q", name, got, body)
		}
	}
}

func TestExtractFromArchiveTarGz(t *testing.T) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	contents := map[string]string{
		"package/index.js":   "console.log('hi');\n",
		"package/inner/a.go": "package main\n",
	}
	for name, body := range contents {
		if err := tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(body)), Mode: 0o644}); err != nil {
			t.Fatalf("write header %q: %v", name, err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("write body %q: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	got, err := extractMember(buf.Bytes(), "tar.gz", "index.js", 1<<20)
	if err != nil {
		t.Fatalf("extract index.js: %v", err)
	}
	if string(got) != contents["package/index.js"] {
		t.Errorf("index.js body = %q, want %q", got, contents["package/index.js"])
	}

	if _, err := extractMember(buf.Bytes(), "tar.gz", "missing.txt", 1<<20); err == nil {
		t.Error("expected not-found error for missing path")
	}
}

func TestExtractFromArchiveZip(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("foo/bar.json")
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := w.Write([]byte(`{"name":"bar"}`)); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}

	got, err := extractMember(buf.Bytes(), "zip", "bar.json", 1<<20)
	if err != nil {
		t.Fatalf("extract bar.json: %v", err)
	}
	if string(got) != `{"name":"bar"}` {
		t.Errorf("got %q", got)
	}

	if _, err := extractMember(buf.Bytes(), "whl", "missing", 1<<20); err == nil {
		t.Error("expected not-found error for missing path (zip-family)")
	}
}

func TestExtractFromArchiveUnsupported(t *testing.T) {
	if _, err := extractMember([]byte("xx"), "rar", "x", 1024); err == nil {
		t.Error("expected unsupported-archive error for rar")
	}
}

func TestExtractFromArchiveTooLarge(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("big.txt")
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := w.Write(bytes.Repeat([]byte("A"), 1024)); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}

	if _, err := extractMember(buf.Bytes(), "zip", "big.txt", 100); err == nil {
		t.Error("expected too-large error when entry exceeds maxBytes")
	}
}
