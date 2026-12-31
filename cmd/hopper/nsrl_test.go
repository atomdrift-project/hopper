package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

func testNSRLInput(t *testing.T, sha string, setup ...func(*sql.DB)) knownHashInput {
	t.Helper()
	snapshotID := strings.Repeat("a", 64)
	dir := filepath.Join(t.TempDir(), snapshotID)
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "database.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(t.Context(), `
		CREATE TABLE VERSION (version TEXT, build_set TEXT, release_date TEXT);
		CREATE TABLE FILE (sha256 TEXT, sha1 TEXT, md5 TEXT, file_name TEXT, file_size INTEGER, package_id INTEGER,
			PRIMARY KEY (sha256, sha1, md5, file_name, file_size, package_id));
		CREATE TABLE PKG (package_id INTEGER, name TEXT, version TEXT, operating_system_id INTEGER,
			manufacturer_id INTEGER, language TEXT, application_type TEXT);
		CREATE TABLE MFG (manufacturer_id INTEGER, name TEXT);
		CREATE TABLE OS (operating_system_id INTEGER, name TEXT, version TEXT);
		INSERT INTO VERSION VALUES ('2026.12.1', 'Modern Minimal', '2026-12-01');
		INSERT INTO MFG VALUES (1, 'Publisher');
		INSERT INTO OS VALUES (2, 'Example OS', '3');
		INSERT INTO PKG VALUES (3, 'Example Product', '4', 2, 1, 'English', 'Utility');
		INSERT INTO FILE VALUES (?, 'sha1', 'md5', 'example.dll', 42, 3);`, strings.ToUpper(sha))
	if err != nil {
		t.Fatal(errors.Join(err, db.Close()))
	}
	for _, add := range setup {
		add(db)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	digest, err := hex.DecodeString(sha)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hashes.bin"), digest, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := referenceCatalogManifest{
		Release: "2026.12.1", Snapshot: snapshotID, N: 1,
		Hashes: hexSum(digest), Sources: json.RawMessage(`[{"member":"RDS_2026.12.1_modern_minimal.db"}]`),
	}
	body, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(dir, "snapshot.json")
	if err := os.WriteFile(snapshot, body, 0o600); err != nil {
		t.Fatal(err)
	}
	input, err := openNSRLImport(t.Context(), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := input.close(); err != nil {
			t.Error(err)
		}
	})
	return input
}

func TestNSRLCatalog(t *testing.T) {
	sha := hexSum([]byte("catalog artifact"))
	input := testNSRLInput(t, sha)
	row, err := input.next()
	if err != nil || row.Truncated || len(row.Identities) != 1 ||
		row.EvidencedOn == nil || row.EvidencedOn.Format(time.DateOnly) != "2026-12-01" {
		t.Fatalf("catalog lookup = %+v, err=%v", row, err)
	}
	got := row.Identities[0]
	if got.FileName != "example.dll" || got.Size == nil || *got.Size != 42 || got.Product != "Example Product" ||
		got.Publisher != "Publisher" || got.OperatingSystem != "Example OS" || input.catalog.Release != "2026.12.1" {
		t.Errorf("wrong reference identity: %+v", got)
	}
	if _, err := input.next(); !errors.Is(err, io.EOF) {
		t.Errorf("catalog EOF = %v", err)
	}
}

func TestNSRLSelectsOneRepresentativeAcrossAllMatches(t *testing.T) {
	sha := "ab" + strings.Repeat("1", 62)
	input := testNSRLInput(t, sha, func(db *sql.DB) {
		_, err := db.ExecContext(t.Context(), `
			INSERT INTO MFG VALUES (5, 'Unknown');
			UPDATE PKG SET version = 'n/a', manufacturer_id = 5 WHERE package_id = 3;
			WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 40)
			INSERT INTO FILE SELECT ?, 'sha1', 'md5', printf('00-%03d.dll', i), 42, 3 FROM n;
			INSERT INTO PKG VALUES (4, 'Example Product', '4', 2, 1, 'English', 'Utility');
			INSERT INTO FILE VALUES (?, 'sha1', 'md5', 'preferred.dll', 42, 4);
			INSERT INTO FILE VALUES (?, 'sha1', 'md5', 'other.dll', 42, 4);
			INSERT INTO FILE VALUES (?, 'sha1', 'md5', 'OTHER.DLL', 42, 4);
			INSERT INTO FILE VALUES (?, 'sha1', 'md5', 'aa-weak.dll', 42, 3);`,
			strings.ToUpper(sha), strings.ToUpper(sha), sha, strings.ToUpper(sha), "aB"+sha[2:])
		if err != nil {
			t.Fatal(err)
		}
	})
	row, err := input.next()
	if err != nil || !row.Truncated || len(row.Identities) != 1 {
		t.Fatalf("representative = %+v, %v", row, err)
	}
	got := row.Identities[0]
	if got.FileName != "OTHER.DLL" || got.Publisher != "Publisher" || got.ProductVersion != "4" || got.OperatingSystem != "Example OS" {
		t.Fatalf("wrong representative: %+v", got)
	}
	if _, err := input.next(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected end of digest stream: %v", err)
	}
}

func TestLookupReferencePrecedence(t *testing.T) {
	api, st, pool := verdictAPI(t)
	sha := hexSum([]byte("catalog artifact"))
	input := testNSRLInput(t, sha)
	if _, err := st.ReplaceKnownHashes(t.Context(), input.catalog, input.next); err != nil {
		t.Fatal(err)
	}
	lookup := func(status int, digest string) hopper.LookupRecord {
		t.Helper()
		w := httptest.NewRecorder()
		api.handleV1Lookup(w, httptest.NewRequest(http.MethodGet, "/v1/lookup?sha256="+digest, http.NoBody))
		if w.Code != status {
			t.Fatalf("status = %d, want %d: %s", w.Code, status, w.Body.String())
		}
		var record hopper.LookupRecord
		if status == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &record); err != nil {
				t.Fatal(err)
			}
		}
		return record
	}
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	lookup(http.StatusNotFound, hexSum([]byte("unknown")))
	if r := lookup(http.StatusOK, sha); r.State != hopper.StateReference || r.Severity != "benign" || r.VerdictSource != "nsrl" ||
		r.FiresAt != nil || r.EngineVersion != nil || len(r.Evidence) != 1 || r.Evidence[0].Reference == nil ||
		len(r.Evidence[0].Reference.Identities) != 1 || r.Evidence[0].Reference.Identities[0].FileName != "example.dll" {
		t.Fatalf("NSRL only = %+v", r)
	}
	openbsd := store.KnownHashCatalog{
		Source: "openbsd", Dataset: "release-8.0", Release: "8.0",
		Snapshot: sha256.Sum256([]byte("openbsd fixture")), Provenance: json.RawMessage(`[]`), N: 1,
	}
	alreadyRead := false
	_, err := st.ReplaceKnownHashes(t.Context(), openbsd, func() (store.KnownHash, error) {
		if alreadyRead {
			return store.KnownHash{}, io.EOF
		}
		alreadyRead = true
		return store.KnownHash{
			SHA256:     sha256.Sum256([]byte("catalog artifact")),
			Identities: []store.ReferenceIdentity{{FileName: "bsd", Architecture: "amd64"}},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := lookup(http.StatusOK, sha); r.Severity != "benign" || r.VerdictSource != "nsrl" || len(r.Evidence) != 1 ||
		r.Evidence[0].Source != "nsrl" || r.Evidence[0].Reference == nil ||
		len(r.Evidence[0].Reference.Identities) != 1 || r.Evidence[0].Reference.IdentityEvidencedOn != "2026-12-01" {
		t.Fatalf("oldest catalog sighting = %+v", r)
	}

	exec(`INSERT INTO sightings (subject, source, claim) VALUES ($1, 'advisory', 'vulnerable')`, sha)
	if r := lookup(http.StatusOK, sha); r.State != hopper.StateReference || r.Severity != "" || r.VerdictSource != "" || len(r.Evidence) != 2 {
		t.Fatalf("NSRL and informational sighting = %+v", r)
	}
	exec(`UPDATE sightings SET claim = 'suspicious' WHERE subject = $1`, sha)
	if r := lookup(http.StatusOK, sha); !r.UncorroboratedSighting || r.VerdictSource != "" || len(r.Evidence) != 2 {
		t.Fatalf("NSRL and suspicious sighting = %+v", r)
	}
	exec(`UPDATE sightings SET claim = 'malicious', basis = 'reviewed' WHERE subject = $1`, sha)
	if r := lookup(http.StatusOK, sha); r.FiresAt == nil || *r.FiresAt != hopper.CriticalLevel || r.VerdictSource != "" || len(r.Evidence) != 2 {
		t.Fatalf("NSRL and reviewed sighting = %+v", r)
	}
	exec(`DELETE FROM sightings WHERE subject = $1`, sha)
	exec(`INSERT INTO samples (sha256) VALUES (decode($1, 'hex'))`, sha)
	if r := lookup(http.StatusOK, sha); r.State != hopper.StatePending || r.VerdictSource != "" || len(r.Evidence) != 1 {
		t.Fatalf("NSRL and pending local record = %+v", r)
	}
	exec(`DELETE FROM samples WHERE sha256 = decode($1, 'hex')`, sha)
	exec(`ALTER TABLE sightings RENAME TO unavailable_sightings`)
	lookup(http.StatusInternalServerError, sha)
}
