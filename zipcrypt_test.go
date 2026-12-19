package hopper

import (
	"bytes"
	"embed"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// encryptedZips hold memberRequest, encrypted with "infected" by Info-ZIP
// (check byte from the time) and 7-Zip (check byte from the CRC).
//
//go:embed testdata/member-*.zip
var encryptedZips embed.FS

func encryptedZip(t *testing.T, name string) []byte {
	t.Helper()
	b, err := encryptedZips.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestExtractZipEncrypted(t *testing.T) {
	for _, name := range []string{
		"member-zipcrypto.zip", "member-zipcrypto-stored.zip", "member-zipcrypto-crc.zip",
		"member-aes.zip", "member-aes-stored.zip",
	} {
		t.Run(name, func(t *testing.T) {
			assertMember(t, encryptedZip(t, name), "zip", memberRequest)
		})
	}
}

// TestExtractZipEncryptedDeflated covers members compressed before encryption;
// memberBody is too short for an archiver to compress.
func TestExtractZipEncryptedDeflated(t *testing.T) {
	want := strings.Repeat(memberBody, 40)
	for _, name := range []string{"member-deflated-zipcrypto.zip", "member-deflated-aes.zip"} {
		t.Run(name, func(t *testing.T) {
			archive := encryptedZip(t, name)
			var out bytes.Buffer
			if err := StreamArchiveMember(bytes.NewReader(archive), int64(len(archive)), "zip", memberRequest, 1<<20, func(int64) {}, &out); err != nil {
				t.Fatal(err)
			}
			if out.String() != want {
				t.Errorf("got %d bytes, want %d", out.Len(), len(want))
			}
		})
	}
}

// TestExtractZipEncryptedStoredFile covers the sendfile path for stored
// members of an *os.File, which used to serve the ciphertext as the content.
func TestExtractZipEncryptedStoredFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.zip")
	archive := encryptedZip(t, "member-zipcrypto-stored.zip")
	if err := os.WriteFile(path, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read-only
	var out bytes.Buffer
	if err := StreamArchiveMember(f, int64(len(archive)), "zip", memberRequest, 1<<20, func(int64) {}, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != memberBody {
		t.Errorf("body = %q, want %q", out.String(), memberBody)
	}
}

// TestExtractZipUndecryptable covers an unknown password and damaged
// ciphertext: both fail before a length is announced or a byte written.
func TestExtractZipUndecryptable(t *testing.T) {
	damage := func(name string, at int) []byte {
		b := bytes.Clone(encryptedZip(t, name))
		b[at] ^= 1
		return b
	}
	// The local header and name take 39 bytes; then come the 12-byte header of
	// the old cipher, or the salt and password check (10 bytes for AES-128).
	for name, archive := range map[string][]byte{
		"unknown password":  encryptedZip(t, "member-badpw.zip"),
		"damaged zipcrypto": damage("member-zipcrypto-crc.zip", 39+12+3),
		"damaged aes":       damage("member-aes-stored.zip", 39+11+10+3),
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := StreamArchiveMember(bytes.NewReader(archive), int64(len(archive)), "zip", memberRequest, 1<<20,
				func(int64) { t.Error("setLen called") }, &out)
			if !errors.Is(err, ErrArchiveEncrypted) {
				t.Errorf("got %v, want ErrArchiveEncrypted", err)
			}
			if out.Len() != 0 {
				t.Errorf("wrote %d bytes of a member that did not decrypt", out.Len())
			}
		})
	}
}

// FuzzStreamEncryptedZip checks that malformed encrypted zips never panic.
func FuzzStreamEncryptedZip(f *testing.F) {
	for _, name := range []string{"member-zipcrypto-crc.zip", "member-aes.zip"} {
		b, err := encryptedZips.ReadFile("testdata/" + name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(_ *testing.T, b []byte) {
		//nolint:errcheck // only a panic or hang is a failure
		_ = StreamArchiveMember(bytes.NewReader(b), int64(len(b)), "zip", memberRequest, 1<<20, func(int64) {}, io.Discard)
	})
}
