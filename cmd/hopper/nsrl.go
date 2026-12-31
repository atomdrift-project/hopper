package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/atomdrift-project/hopper/store"
)

// Search the FILE index for all case spellings of one SHA-256 byte. Sorting
// one range at a time bounds SQLite's working set and combines mixed-case
// copies of the same digest.
const nsrlImportQuery = `WITH prefixes AS (
	SELECT DISTINCT column1 AS prefix FROM (VALUES (?), (?), (?), (?))
)
SELECT lower(f.sha256), f.file_name, f.file_size, coalesce(p.name, ''), coalesce(p.version, ''),
	coalesce(m.name, ''), coalesce(o.name, ''), coalesce(o.version, ''),
	coalesce(p.language, ''), coalesce(p.application_type, '')
FROM prefixes x
CROSS JOIN FILE f ON f.sha256 >= x.prefix AND f.sha256 < x.prefix || char(127)
LEFT JOIN PKG p ON p.package_id = f.package_id
LEFT JOIN MFG m ON m.manufacturer_id = p.manufacturer_id
LEFT JOIN OS o ON o.operating_system_id = p.operating_system_id
ORDER BY lower(f.sha256)`

type nsrlIdentity struct {
	fields [8]string
	size   sql.NullInt64
}

// score orders a complete file and package association first. More precise
// version and OS information then distinguish otherwise useful matches.
func (i *nsrlIdentity) rank() (score uint8, normalized [8]string) {
	for j, field := range i.fields {
		field = strings.ToLower(strings.TrimSpace(field))
		switch field {
		case "-", "?", "unknown", "n/a", "none", "unspecified", "not specified", "not available",
			"unknown operating system", "unknown manufacturer", "unknown publisher":
			normalized[j] = ""
		default:
			normalized[j] = field
		}
	}
	file, product, version := normalized[0] != "", normalized[1] != "", normalized[2] != ""
	publisher, osName, osVersion := normalized[3] != "", normalized[4] != "", normalized[5] != ""
	for _, present := range [8]bool{
		file && product && publisher, product && publisher && version,
		file, product, publisher, version, osName, osVersion,
	} {
		score <<= 1
		if present {
			score++
		}
	}
	return score, normalized
}

func (i *nsrlIdentity) reference(normalized [8]string) store.ReferenceIdentity {
	fields := i.fields
	for j, field := range normalized {
		if field == "" {
			fields[j] = ""
		}
	}
	ref := store.ReferenceIdentity{
		FileName: fields[0], Product: fields[1], ProductVersion: fields[2], Publisher: fields[3],
		OperatingSystem: fields[4], OSVersion: fields[5], Language: fields[6], ApplicationType: fields[7],
	}
	if i.size.Valid {
		ref.Size = &i.size.Int64
	}
	return ref
}

func openNSRLImport(ctx context.Context, manifest string) (knownHashInput, error) {
	input, err := referenceExportInput(manifest)
	if err != nil {
		return knownHashInput{}, err
	}
	// The database and the digest stream are pinned to the same generation.
	dbPath, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(input.DigestPath), "database.db"))
	if err != nil {
		return knownHashInput{}, err
	}
	uri := url.URL{Scheme: "file", Path: dbPath, RawQuery: "mode=ro&immutable=1&_query_only=1"}
	db, err := sql.Open("sqlite3", uri.String())
	if err != nil {
		return knownHashInput{}, err
	}
	digests, err := os.Open(input.DigestPath)
	if err != nil {
		return knownHashInput{}, errors.Join(err, db.Close())
	}
	var stream nsrlIdentityStream
	closeInput := func() error {
		return errors.Join(stream.close(), digests.Close(), db.Close())
	}
	var release, buildSet string
	if err := db.QueryRowContext(ctx, `SELECT version, build_set FROM VERSION ORDER BY release_date DESC LIMIT 1`).
		Scan(&release, &buildSet); err != nil {
		return knownHashInput{}, errors.Join(err, closeInput())
	}
	snapshot := input.Catalog
	if release != snapshot.Release || !strings.EqualFold(strings.TrimSuffix(strings.ToLower(buildSet), " minimal"), input.Dataset) {
		return knownHashInput{}, errors.Join(errors.New("NSRL database version or dataset differs from its snapshot"), closeInput())
	}
	catalog := store.KnownHashCatalog{
		Source: "nsrl", Dataset: input.Dataset, Release: release, Provenance: snapshot.Sources, N: snapshot.N,
		// Reimport a previously loaded NIST generation when the selection policy changes.
		Snapshot: sha256.Sum256([]byte("nsrl-representative-identity-v1:" + snapshot.Snapshot)),
	}
	hasher := sha256.New()
	raw := bufio.NewReaderSize(io.TeeReader(digests, hasher), 1<<20)
	next := func() (store.KnownHash, error) {
		var row store.KnownHash
		if stream.stmt == nil {
			stream.stmt, err = db.PrepareContext(ctx, nsrlImportQuery)
			if err != nil {
				return row, err
			}
			if err := stream.advance(ctx); err != nil {
				return row, err
			}
		}
		_, err := io.ReadFull(raw, row.SHA256[:])
		if errors.Is(err, io.EOF) {
			if stream.current != "" || hex.EncodeToString(hasher.Sum(nil)) != snapshot.Hashes {
				return row, errors.New("NSRL digest file does not match its database and manifest")
			}
			return row, io.EOF
		}
		if err != nil {
			return row, err
		}
		key := hex.EncodeToString(row.SHA256[:])
		if stream.current != key {
			return row, fmt.Errorf("NSRL digest %s not found in ordered database identities", key)
		}
		identity, truncated, err := stream.representative(ctx, key)
		if err != nil {
			return row, err
		}
		row.Truncated = truncated
		row.Identities = []store.ReferenceIdentity{identity}
		return row, nil
	}
	return knownHashInput{catalog: catalog, next: next, close: closeInput}, nil
}

type nsrlIdentityStream struct {
	stmt      *sql.Stmt
	rows      *sql.Rows
	current   string
	candidate nsrlIdentity
	prefix    int
}

func (s *nsrlIdentityStream) advance(ctx context.Context) error {
	for {
		if s.rows != nil {
			if s.rows.Next() {
				f := &s.candidate.fields
				if err := s.rows.Scan(&s.current, &f[0], &s.candidate.size, &f[1], &f[2], &f[3], &f[4], &f[5], &f[6], &f[7]); err != nil {
					return err
				}
				if !validSHA256(s.current) {
					return fmt.Errorf("invalid SHA-256 in NSRL database: %q", s.current)
				}
				return nil
			}
			if err := errors.Join(s.rows.Err(), s.rows.Close()); err != nil {
				return err
			}
			s.rows = nil
		}
		if s.prefix == 256 {
			s.current = ""
			return nil
		}
		lo := fmt.Sprintf("%02x", s.prefix)
		hi := strings.ToUpper(lo)
		//nolint:rowserrcheck // advance checks rows.Err when the range is exhausted.
		rows, err := s.stmt.QueryContext(ctx, lo, hi, lo[:1]+hi[1:], hi[:1]+lo[1:])
		if err != nil {
			return err
		}
		s.rows = rows
		s.prefix++
	}
}

func (s *nsrlIdentityStream) representative(ctx context.Context, key string) (ref store.ReferenceIdentity, truncated bool, err error) {
	best := s.candidate
	bestScore, bestFields := best.rank()
	for {
		if err := s.advance(ctx); err != nil {
			return ref, false, err
		}
		if s.current != key {
			return best.reference(bestFields), truncated, nil
		}
		if s.candidate == best {
			continue
		}
		truncated = true
		score, fields := s.candidate.rank()
		if score < bestScore {
			continue
		}
		if score == bestScore {
			order := slices.Compare(fields[:], bestFields[:])
			if order == 0 {
				order = slices.Compare(s.candidate.fields[:], best.fields[:])
			}
			if order > 0 || order == 0 && (!s.candidate.size.Valid || best.size.Valid && s.candidate.size.Int64 >= best.size.Int64) {
				continue
			}
		}
		best, bestScore, bestFields = s.candidate, score, fields
	}
}

func (s *nsrlIdentityStream) close() error {
	var rowErr, stmtErr error
	if s.rows != nil {
		rowErr = s.rows.Close()
	}
	if s.stmt != nil {
		stmtErr = s.stmt.Close()
	}
	return errors.Join(rowErr, stmtErr)
}
