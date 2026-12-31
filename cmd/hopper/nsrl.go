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
	"time"

	"github.com/atomdrift-project/hopper/store"
)

// Search the FILE index for all case spellings of one SHA-256 byte. Sorting
// one range at a time bounds SQLite's working set and combines mixed-case
// copies of the same digest.
const nsrlImportQuery = `WITH prefixes AS (
	SELECT DISTINCT column1 AS prefix FROM (VALUES (?), (?), (?), (?))
)
SELECT lower(f.sha256), f.file_name, f.file_size, f.package_id
FROM prefixes x
CROSS JOIN FILE f ON f.sha256 >= x.prefix AND f.sha256 < x.prefix || char(127)
ORDER BY lower(f.sha256)`

const nsrlPackageQuery = `SELECT p.package_id, coalesce(p.name, ''), coalesce(p.version, ''),
	coalesce(m.name, ''), coalesce(o.name, ''), coalesce(o.version, ''),
	coalesce(p.language, ''), coalesce(p.application_type, '')
FROM PKG p
LEFT JOIN MFG m ON m.manufacturer_id = p.manufacturer_id
LEFT JOIN OS o ON o.operating_system_id = p.operating_system_id`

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

type nsrlPackage struct {
	identity  nsrlIdentity
	alternate bool
}

// Package aliases repeat across many FILE rows. Pick the best package
// description once per package ID before reading the digest stream.
func loadNSRLPackages(ctx context.Context, db *sql.DB) (map[int64]nsrlPackage, error) {
	rows, err := db.QueryContext(ctx, nsrlPackageQuery)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // Read-only rows report stream errors through rows.Err.
	packages := make(map[int64]nsrlPackage)
	for rows.Next() {
		var id int64
		var identity nsrlIdentity
		f := &identity.fields
		if err := rows.Scan(&id, &f[1], &f[2], &f[3], &f[4], &f[5], &f[6], &f[7]); err != nil {
			return nil, err
		}
		current, ok := packages[id]
		if !ok {
			packages[id] = nsrlPackage{identity: identity}
			continue
		}
		if current.identity == identity {
			continue
		}
		current.alternate = true
		score, fields := identity.rank()
		bestScore, bestFields := current.identity.rank()
		if identity.preferred(score, fields, &current.identity, bestScore, bestFields) {
			current.identity = identity
		}
		packages[id] = current
	}
	return packages, rows.Err()
}

func (i *nsrlIdentity) preferred(score uint8, fields [8]string, best *nsrlIdentity, bestScore uint8, bestFields [8]string) bool {
	if score != bestScore {
		return score > bestScore
	}
	order := slices.Compare(fields[:], bestFields[:])
	if order == 0 {
		order = slices.Compare(i.fields[:], best.fields[:])
	}
	return order < 0 || order == 0 && i.size.Valid && (!best.size.Valid || i.size.Int64 < best.size.Int64)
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
	var release, buildSet, releaseDate string
	if err := db.QueryRowContext(ctx, `SELECT version, build_set, coalesce(date(release_date), '') FROM VERSION ORDER BY release_date DESC LIMIT 1`).
		Scan(&release, &buildSet, &releaseDate); err != nil {
		return knownHashInput{}, errors.Join(err, closeInput())
	}
	snapshot := input.Catalog
	if release != snapshot.Release || !strings.EqualFold(strings.TrimSuffix(strings.ToLower(buildSet), " minimal"), input.Dataset) {
		return knownHashInput{}, errors.Join(errors.New("NSRL database version or dataset differs from its snapshot"), closeInput())
	}
	var evidencedOn *time.Time
	if releaseDate != "" {
		date, err := time.Parse(time.DateOnly, releaseDate)
		if err != nil {
			return knownHashInput{}, errors.Join(err, closeInput())
		}
		evidencedOn = &date
	}
	catalog := store.KnownHashCatalog{
		Source: "nsrl", Dataset: input.Dataset, Release: release, Provenance: snapshot.Sources, N: snapshot.N,
		// Reimport a previously loaded NIST generation when the selection policy changes.
		Snapshot: sha256.Sum256([]byte("nsrl-representative-identity-v2:" + snapshot.Snapshot)),
	}
	hasher := sha256.New()
	raw := bufio.NewReaderSize(io.TeeReader(digests, hasher), 1<<20)
	next := func() (store.KnownHash, error) {
		var row store.KnownHash
		if stream.stmt == nil {
			stream.packages, err = loadNSRLPackages(ctx, db)
			if err != nil {
				return row, err
			}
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
		row.EvidencedOn = evidencedOn
		row.Identities = []store.ReferenceIdentity{identity}
		return row, nil
	}
	return knownHashInput{catalog: catalog, next: next, close: closeInput}, nil
}

type nsrlIdentityStream struct {
	packages  map[int64]nsrlPackage
	stmt      *sql.Stmt
	rows      *sql.Rows
	current   string
	candidate nsrlIdentity
	prefix    int
	alternate bool
}

func (s *nsrlIdentityStream) advance(ctx context.Context) error {
	for {
		if s.rows != nil {
			if s.rows.Next() {
				var name string
				var size sql.NullInt64
				var packageID int64
				if err := s.rows.Scan(&s.current, &name, &size, &packageID); err != nil {
					return err
				}
				pkg := s.packages[packageID]
				s.candidate, s.alternate = pkg.identity, pkg.alternate
				s.candidate.fields[0], s.candidate.size = name, size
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
	truncated = s.alternate
	bestScore, bestFields := best.rank()
	for {
		if err := s.advance(ctx); err != nil {
			return ref, false, err
		}
		if s.current != key {
			return best.reference(bestFields), truncated, nil
		}
		truncated = truncated || s.alternate
		if s.candidate == best {
			continue
		}
		truncated = true
		score, fields := s.candidate.rank()
		if s.candidate.preferred(score, fields, &best, bestScore, bestFields) {
			best, bestScore, bestFields = s.candidate, score, fields
		}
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
