package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestKnownHashReplacementIsAtomicAndCountsDistinctDigests(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	a, b := sha256.Sum256([]byte("a")), sha256.Sum256([]byte("b"))
	catalog := KnownHashCatalog{
		Source: "openbsd", Dataset: "release-8.0", Release: "8.0",
		Snapshot: sha256.Sum256([]byte("initial")), Provenance: json.RawMessage(`[]`), N: 1,
	}
	input := func(key [32]byte) func() (KnownHash, error) {
		return seqKnownHashes([]KnownHash{{SHA256: key, Identities: []ReferenceIdentity{{FileName: "bsd"}}}}, io.EOF)
	}
	if unchanged, err := st.ReplaceKnownHashes(ctx, catalog, input(a)); err != nil || unchanged {
		t.Fatalf("first import = %v, %v", unchanged, err)
	}
	if unchanged, err := st.ReplaceKnownHashes(ctx, catalog, func() (KnownHash, error) {
		t.Fatal("an active snapshot was read again")
		return KnownHash{}, io.EOF
	}); err != nil || !unchanged {
		t.Fatalf("retry = %v, %v", unchanged, err)
	}
	catalog.Snapshot = sha256.Sum256([]byte("updated"))
	broken := seqKnownHashes([]KnownHash{{SHA256: b}}, errors.New("checksum mismatch"))
	if _, err := st.ReplaceKnownHashes(ctx, catalog, broken); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("bad import = %v", err)
	}
	check := func(key [32]byte, want int) {
		t.Helper()
		matches, _, err := st.KnownHashMatches(ctx, key[:], true)
		if err != nil || len(matches) != want {
			t.Fatalf("matches = %+v, %v; want %d", matches, err, want)
		}
	}
	check(a, 1)
	check(b, 0)
	if unchanged, err := st.ReplaceKnownHashes(ctx, catalog, input(b)); err != nil || unchanged {
		t.Fatalf("updated import = %v, %v", unchanged, err)
	}
	check(a, 0)
	check(b, 1)

	catalog.Source, catalog.Dataset, catalog.Release = "nsrl", "modern", "2026.12.1"
	catalog.N = 2
	rows := []KnownHash{{SHA256: a}, {SHA256: b}}
	slices.SortFunc(rows, func(a, b KnownHash) int { return bytes.Compare(a.SHA256[:], b.SHA256[:]) })
	if _, err := st.ReplaceKnownHashes(ctx, catalog, seqKnownHashes(rows, io.EOF)); err != nil {
		t.Fatal(err)
	}
	check(a, 1)
	check(b, 2)
	if count, err := st.CountHashes(ctx, nil); err != nil || count.Total != 2 {
		t.Fatalf("coverage = %+v, %v; want 2 distinct hashes", count, err)
	}
}

func seqKnownHashes(rows []KnownHash, terminal error) func() (KnownHash, error) {
	return func() (KnownHash, error) {
		if len(rows) == 0 {
			return KnownHash{}, terminal
		}
		row := rows[0]
		rows = rows[1:]
		return row, nil
	}
}
