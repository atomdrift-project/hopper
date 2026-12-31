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
	"time"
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

func TestKnownHashKeepsOneOldestIdentity(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	key := sha256.Sum256([]byte("shared binary"))
	replacement := sha256.Sum256([]byte("replacement"))
	oldest := time.Date(2024, time.January, 3, 0, 0, 0, 0, time.UTC)
	newer := oldest.AddDate(1, 0, 0)
	publish := func(source, release, name string, digest [32]byte, date *time.Time) {
		t.Helper()
		catalog := KnownHashCatalog{
			Source: source, Dataset: "test", Release: release,
			Snapshot: sha256.Sum256([]byte(source + release)), Provenance: json.RawMessage(`[]`), N: 1,
		}
		row := KnownHash{SHA256: digest, Identities: []ReferenceIdentity{{FileName: name}}, EvidencedOn: date}
		if _, err := st.ReplaceKnownHashes(ctx, catalog, seqKnownHashes([]KnownHash{row}, io.EOF)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(active bool) {
		t.Helper()
		matches, _, err := st.KnownHashMatches(ctx, key[:], true)
		if err != nil || len(matches) != 2 {
			t.Fatalf("matches = %+v, %v", matches, err)
		}
		winner := matches[0]
		if winner.Source != "nsrl" || winner.Active != active || winner.IdentityRelease != "historic" ||
			len(winner.Identities) != 1 || winner.Identities[0].FileName != "original" ||
			winner.FirstEvidencedOn == nil || !winner.FirstEvidencedOn.Equal(oldest) ||
			winner.IdentityEvidencedOn == nil || !winner.IdentityEvidencedOn.Equal(oldest) ||
			len(matches[1].Identities) != 0 || matches[1].FirstEvidencedOn == nil || !matches[1].FirstEvidencedOn.Equal(newer) {
			t.Fatalf("matches = %+v", matches)
		}
		var payloads int
		if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM known_hashes
			WHERE sha256=$1 AND identities NOT IN ('[]'::bytea, 'null'::bytea)`, key[:]).Scan(&payloads); err != nil || payloads != 1 {
			t.Fatalf("stored payloads = %d, %v", payloads, err)
		}
	}
	publish("openbsd", "newer", "alternative", key, &newer)
	publish("nsrl", "historic", "original", key, &oldest)
	check(true)
	publish("nsrl", "current", "renamed", key, &newer)
	check(true)
	publish("nsrl", "withdrawn", "different binary", replacement, &newer)
	check(false)
	publish("openbsd", "withdrawn", "different binary", replacement, &newer)
	if matches, _, err := st.KnownHashMatches(ctx, key[:], true); err != nil || len(matches) != 0 {
		t.Fatalf("withdrawn matches = %+v, %v", matches, err)
	}
	if count, err := st.CountHashes(ctx, nil); err != nil || count.Total != 1 {
		t.Fatalf("coverage = %+v, %v; want one active digest", count, err)
	}
	publish("openbsd", "restored", "restored binary", key, &newer)
	check(false)
}

func TestKnownHashDateUpgradePreservesExistingMembers(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	key := sha256.Sum256([]byte("legacy binary"))
	catalog := KnownHashCatalog{
		Source: "nsrl", Dataset: "modern", Release: "original",
		Snapshot: sha256.Sum256([]byte("original")), Provenance: json.RawMessage(`[]`), N: 1,
	}
	row := KnownHash{SHA256: key, Identities: []ReferenceIdentity{{FileName: "legacy"}}}
	if _, err := st.ReplaceKnownHashes(ctx, catalog, seqKnownHashes([]KnownHash{row}, io.EOF)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `ALTER TABLE known_hashes DROP COLUMN first_evidenced_on,
		DROP COLUMN identity_evidenced_on, DROP COLUMN identity_rank, DROP COLUMN identity_release, DROP COLUMN active`); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		matches, _, err := st.KnownHashMatches(ctx, key[:], true)
		if err != nil || len(matches) != 1 || !matches[0].Active || matches[0].FirstEvidencedOn != nil ||
			len(matches[0].Identities) != 1 || matches[0].Identities[0].FileName != "legacy" {
			t.Fatalf("attempt %d: legacy match = %+v, %v", i, matches, err)
		}
		if err := st.Upgrade(ctx); err != nil {
			t.Fatal(err)
		}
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
