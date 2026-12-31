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
	check(a, 1) // The withdrawn sighting remains visible as historical evidence.
	check(b, 1)

	catalog.Source, catalog.Dataset, catalog.Release = "nsrl", "modern", "2026.12.1"
	catalog.N = 2
	rows := []KnownHash{{SHA256: a}, {SHA256: b}}
	slices.SortFunc(rows, func(a, b KnownHash) int { return bytes.Compare(a.SHA256[:], b.SHA256[:]) })
	if _, err := st.ReplaceKnownHashes(ctx, catalog, seqKnownHashes(rows, io.EOF)); err != nil {
		t.Fatal(err)
	}
	check(a, 1)
	check(b, 1)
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
		if err != nil || len(matches) != 1 {
			t.Fatalf("matches = %+v, %v", matches, err)
		}
		winner := matches[0]
		if winner.Source != "nsrl" || winner.Active != active || winner.IdentityRelease != "historic" ||
			len(winner.Identities) != 1 || winner.Identities[0].FileName != "original" ||
			winner.FirstEvidencedOn == nil || !winner.FirstEvidencedOn.Equal(oldest) ||
			winner.IdentityEvidencedOn == nil || !winner.IdentityEvidencedOn.Equal(oldest) {
			t.Fatalf("matches = %+v", matches)
		}
		var payloads int
		if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM known_hash_sightings WHERE sha256=$1`, key[:]).Scan(&payloads); err != nil || payloads != 1 {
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
	check(false)
	if count, err := st.CountHashes(ctx, nil); err != nil || count.Total != 1 {
		t.Fatalf("coverage = %+v, %v; want one active digest", count, err)
	}
	publish("openbsd", "restored", "restored binary", key, &newer)
	check(false)
	publish("nsrl", "restored", "restored original", key, &newer)
	check(true)
}

func TestKnownHashDateUpgradePreservesExistingMembers(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	key := sha256.Sum256([]byte("legacy binary"))
	catalog := KnownHashCatalog{
		Source: "nsrl", Dataset: "modern", Release: "original",
		Snapshot: sha256.Sum256([]byte("original")), Provenance: json.RawMessage(`[]`), N: 1,
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO known_hash_catalogs VALUES (1,$1,$2,$3,$4,$5,$6)`,
		catalog.Source, catalog.Dataset, catalog.Release, catalog.Snapshot[:], catalog.Provenance, catalog.N); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO known_hashes (sha256,catalog_id,identities,truncated)
		VALUES ($1,1,$2,false)`, key[:], []byte(`[{"file_name":"legacy","architecture":"x86_64"}]`)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `ALTER TABLE known_hashes DROP COLUMN first_evidenced_on,
		DROP COLUMN identity_evidenced_on, DROP COLUMN identity_rank, DROP COLUMN identity_release, DROP COLUMN active`); err != nil {
		t.Fatal(err)
	}
	if matches, _, err := st.KnownHashMatches(ctx, key[:], true); err != nil || len(matches) != 1 {
		t.Fatalf("legacy match = %+v, %v", matches, err)
	}
	for _, wantN := range []int64{1, 0} {
		if n, err := st.CompactKnownHashes(ctx); err != nil || n != wantN {
			t.Fatalf("copied %d, %v; want %d", n, err, wantN)
		}
	}
	matches, _, err := st.KnownHashMatches(ctx, key[:], true)
	if err != nil || len(matches) != 1 || !matches[0].Active || matches[0].FirstEvidencedOn != nil ||
		len(matches[0].Identities) != 1 || matches[0].Identities[0].FileName != "legacy" ||
		matches[0].Identities[0].Architecture != "amd64" {
		t.Fatalf("migrated match = %+v, %v", matches, err)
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

func TestKnownHashKeepsOldestWinbindexSighting(t *testing.T) {
	for _, first := range []string{"nsrl", "winbindex"} {
		t.Run(first+" first", func(t *testing.T) {
			st := open(t)
			digest := sha256.Sum256([]byte("shared Windows file"))
			released := time.Date(2021, time.May, 11, 0, 0, 0, 0, time.UTC)
			nsrlDate := released.AddDate(2, 0, 0)
			second := "nsrl"
			if first == second {
				second = "winbindex"
			}
			for _, source := range []string{first, second} {
				id := ReferenceIdentity{FileName: "nsrl.dll"}
				date := &nsrlDate
				if source == "winbindex" {
					id = ReferenceIdentity{FileName: "indexed.dll", Update: "KB123"}
					date = &released
				}
				catalog := KnownHashCatalog{
					Source: source, Dataset: "test", Release: "test",
					Snapshot: sha256.Sum256([]byte(source)), Provenance: json.RawMessage(`[]`), N: 1,
				}
				row := KnownHash{SHA256: digest, Identities: []ReferenceIdentity{id}, EvidencedOn: date}
				if _, err := st.ReplaceKnownHashes(t.Context(), catalog, seqKnownHashes([]KnownHash{row}, io.EOF)); err != nil {
					t.Fatal(err)
				}
			}
			matches, _, err := st.KnownHashMatches(t.Context(), digest[:], false)
			if err != nil || len(matches) != 1 {
				t.Fatalf("matches = %+v, %v", matches, err)
			}
			if matches[0].Source != "winbindex" || len(matches[0].Identities) != 1 || matches[0].Identities[0].FileName != "indexed.dll" ||
				matches[0].FirstEvidencedOn == nil || !matches[0].FirstEvidencedOn.Equal(released) {
				t.Fatalf("matches = %+v", matches)
			}
		})
	}
}

func TestCompactKnownHashesKeepsOldestEvidenceAndReplayRestoresIdentity(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	digest := sha256.Sum256([]byte("shared executable"))
	snapshot := sha256.Sum256([]byte("current"))
	if _, err := st.pool.Exec(ctx, `INSERT INTO known_hash_catalogs VALUES
		(1,'nsrl','modern','current',$1,'[]',1),(2,'winbindex','current','current',$1,'[]',1)`, snapshot[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO known_hashes
		(sha256,catalog_id,identities,truncated,first_evidenced_on,identity_evidenced_on)
		VALUES ($1,1,$2,false,'2023-01-01','2023-01-01'),($1,2,'[]',false,'2020-01-01',NULL)`,
		digest[:], []byte(`[{"file_name":"newer.dll"}]`)); err != nil {
		t.Fatal(err)
	}
	date := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	catalog := KnownHashCatalog{
		Source: "winbindex", Dataset: "current", Release: "current",
		Snapshot: snapshot, Provenance: json.RawMessage(`[]`), N: 1,
	}
	row := KnownHash{SHA256: digest, EvidencedOn: &date, Identities: []ReferenceIdentity{
		{FileName: "original.dll", Architecture: "x64", Publisher: "Microsoft"},
	}}
	if _, err := st.ReplaceKnownHashes(ctx, catalog, seqKnownHashes([]KnownHash{row}, io.EOF)); err == nil {
		t.Fatal("legacy import did not require migration")
	}
	if n, err := st.CompactKnownHashes(ctx); err != nil || n != 1 {
		t.Fatalf("copied %d, %v", n, err)
	}
	check := func(wantName string) {
		t.Helper()
		matches, _, err := st.KnownHashMatches(ctx, digest[:], false)
		if err != nil || len(matches) != 1 || matches[0].Source != "winbindex" ||
			matches[0].FirstEvidencedOn == nil || !matches[0].FirstEvidencedOn.Equal(date) {
			t.Fatalf("matches = %+v, %v", matches, err)
		}
		got := matches[0].Identities
		if wantName == "" {
			if len(got) != 0 {
				t.Fatalf("unexpected legacy winner identity: %+v", got)
			}
			return
		}
		if len(got) != 1 || got[0].FileName != wantName || got[0].Architecture != "amd64" || got[0].Publisher != "Microsoft" {
			t.Fatalf("replayed identity = %+v", got)
		}
	}
	check("")
	if unchanged, err := st.ReplayKnownHashes(ctx, catalog, seqKnownHashes([]KnownHash{row}, io.EOF)); err != nil || unchanged {
		t.Fatalf("replay = %v, %v", unchanged, err)
	}
	check("original.dll")
}

func TestKnownHashArchitectureNames(t *testing.T) {
	for _, tc := range []struct{ source, input, want string }{
		{"winbindex", " X64 ", "amd64"},
		{"winbindex", "arm64ec", "arm64-ec"},
		{"rpm", "x86_64_v3", "amd64-v3"},
		{"debian", "armhf", "arm-v7-hardfloat"},
		{"debian", "armel", "arm-eabi-softfloat"},
		{"debian", "ppc64el", "ppc64le"},
		{"debian", "all", "noarch"},
		{"debian", "any", ""},
		{"openbsd", "luna88k", "m88k"},
		{"openbsd", "octeon", "mips64"},
		{"scoop", "64bit", "amd64"},
		{"conda", "linux-64", "amd64"},
		{"oci", "arm64 variant v8", "arm64-v8"},
		{"fdroid", "armeabi-v7a,x86_64,armeabi-v7a", "amd64-v2-android+arm-v7a-android"},
		{"apple", "arm64,universal2,amd64", "amd64+arm64"},
		{"other", "arm64,mystery", ""},
	} {
		if got := knownHashArchitecture(tc.source, tc.input); got != tc.want {
			t.Errorf("%s %q => %q, want %q", tc.source, tc.input, got, tc.want)
		}
	}
}

func TestCompactReferenceIdentityPURL(t *testing.T) {
	got := ReferenceIdentity{Product: "pypi:Example_Name", ProductVersion: "1.2.3"}
	compactReferenceIdentity("deps-dev", &got)
	if got.PURL != "pkg:pypi/example-name@1.2.3" || got.Product != "" || got.ProductVersion != "" {
		t.Fatalf("compact package identity = %+v", got)
	}
	got = ReferenceIdentity{Product: "Windows", ProductVersion: "11"}
	compactReferenceIdentity("nsrl", &got)
	if got.PURL != "" || got.Product != "Windows" || got.ProductVersion != "11" {
		t.Fatalf("compact non-package identity = %+v", got)
	}
}

func TestLegacyKnownHashSightingSelection(t *testing.T) {
	early := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	late := early.AddDate(2, 0, 0)
	nsrl := &legacyHashCatalog{source: "nsrl", dataset: "modern"}
	winbindex := &legacyHashCatalog{source: "winbindex", dataset: "current"}
	older := legacyHashSighting{catalog: winbindex, date: &early}
	newer := legacyHashSighting{catalog: nsrl, date: &late}
	if !older.earlierThan(newer) || newer.earlierThan(older) {
		t.Fatal("the older evidence should win regardless of catalog")
	}
	newer.date = nil
	if !older.earlierThan(newer) || newer.earlierThan(older) {
		t.Fatal("dated evidence should win over an undated sighting")
	}
	newer.date = &early
	if !newer.earlierThan(older) || older.earlierThan(newer) {
		t.Fatal("equal dates should use the stable catalog order")
	}
}
