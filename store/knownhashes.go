package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const knownHashesDDL = `CREATE TABLE IF NOT EXISTS known_hash_catalogs (
	id integer PRIMARY KEY,
	source text NOT NULL,
	dataset text NOT NULL,
	release text NOT NULL,
	snapshot bytea NOT NULL CHECK (octet_length(snapshot) = 32),
	provenance jsonb NOT NULL,
	n bigint NOT NULL CHECK (n > 0),
	UNIQUE (source, dataset)
);
CREATE TABLE IF NOT EXISTS known_hashes (
	sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
	catalog_id integer NOT NULL,
	identities bytea COMPRESSION lz4 NOT NULL,
	truncated boolean NOT NULL,
	PRIMARY KEY (sha256, catalog_id)
);
CREATE INDEX IF NOT EXISTS known_hashes_catalog ON known_hashes USING brin (catalog_id);`

// KnownHashCatalog identifies one complete version of an external catalog.
type KnownHashCatalog struct {
	Source, Dataset, Release string
	Provenance               json.RawMessage
	Snapshot                 [digestBytes]byte
	N                        int64
}

// ReferenceIdentity describes one published association for exact file bytes.
type ReferenceIdentity struct {
	FileName        string `json:"file_name,omitempty"`
	Size            *int64 `json:"size_bytes,omitempty"`
	Product         string `json:"product,omitempty"`
	ProductVersion  string `json:"product_version,omitempty"`
	Publisher       string `json:"publisher,omitempty"`
	OperatingSystem string `json:"operating_system,omitempty"`
	OSVersion       string `json:"os_version,omitempty"`
	Language        string `json:"language,omitempty"`
	ApplicationType string `json:"application_type,omitempty"`
	Architecture    string `json:"architecture,omitempty"`
	DownloadURL     string `json:"download_url,omitempty"`
}

// KnownHash holds one digest and a bounded page of source identities.
type KnownHash struct {
	Identities []ReferenceIdentity
	SHA256     [digestBytes]byte
	Truncated  bool
}

// KnownHashMatch supplies identity together with its source and release.
type KnownHashMatch struct {
	Source, Dataset, Release string
	Identities               []ReferenceIdentity
	Truncated                bool
}

// KnownHashMatches uses the digest-leading index for all sources. When a
// reference might supply a verdict, check corpus and sighting precedence in
// the same database snapshot as the matches.
func (st *Store) KnownHashMatches(ctx context.Context, digest []byte, checkPrecedence bool) ([]KnownHashMatch, bool, error) {
	rows, err := st.pool.Query(ctx, `SELECT c.source, c.dataset, c.release, h.identities, h.truncated,
		$2::boolean AND (EXISTS (SELECT 1 FROM samples WHERE sha256 = $1)
			OR EXISTS (SELECT 1 FROM sightings WHERE subject = encode($1, 'hex')))
		FROM known_hashes h JOIN known_hash_catalogs c ON c.id = h.catalog_id
		WHERE h.sha256 = $1 ORDER BY c.source, c.dataset`, digest, checkPrecedence)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42P01" {
			// An older logical replica serves the corpus while schema healing
			// provisions the two reference tables.
			return nil, false, nil
		}
		return nil, false, err
	}
	defer rows.Close()
	var matches []KnownHashMatch
	var blocked bool
	for rows.Next() {
		var m KnownHashMatch
		var raw []byte
		if err := rows.Scan(&m.Source, &m.Dataset, &m.Release, &raw, &m.Truncated, &blocked); err != nil {
			return nil, false, err
		}
		if err := json.Unmarshal(raw, &m.Identities); err != nil {
			return nil, false, fmt.Errorf("read %s known hash identity: %w", m.Source, err)
		}
		matches = append(matches, m)
	}
	return matches, blocked, rows.Err()
}

// ReplaceKnownHashes serializes bulk imports and consumes a sorted stream.
// Publication is atomic, and updates write only rows changed by the release.
func (st *Store) ReplaceKnownHashes(ctx context.Context, catalog KnownHashCatalog, next func() (KnownHash, error)) (bool, error) {
	if catalog.Source == "" || catalog.Dataset == "" || catalog.Release == "" ||
		catalog.N <= 0 || !json.Valid(catalog.Provenance) {
		return false, errors.New("incomplete known hash catalog")
	}
	var unchanged bool
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('hopper.known_hashes')::bigint)`); err != nil {
			return err
		}
		var id int32
		var snapshot []byte
		err := tx.QueryRow(ctx, `SELECT id, snapshot FROM known_hash_catalogs WHERE source=$1 AND dataset=$2`,
			catalog.Source, catalog.Dataset).Scan(&id, &snapshot)
		existing := err == nil
		if existing && bytes.Equal(snapshot, catalog.Snapshot[:]) {
			unchanged = true
			return nil
		}
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, `INSERT INTO known_hash_catalogs (id,source,dataset,release,snapshot,provenance,n)
				SELECT coalesce(max(id),0)+1,$1,$2,$3,$4,$5,$6 FROM known_hash_catalogs RETURNING id`,
				catalog.Source, catalog.Dataset, catalog.Release, catalog.Snapshot[:], catalog.Provenance, catalog.N).Scan(&id)
		}
		if err != nil {
			return err
		}
		table := pgx.Identifier{"known_hashes"}
		if existing {
			table = pgx.Identifier{"pg_temp", "known_hash_stage"}
			if _, err := tx.Exec(ctx, `CREATE TEMP TABLE known_hash_stage (
				sha256 bytea NOT NULL, catalog_id integer NOT NULL,
				identities bytea NOT NULL, truncated boolean NOT NULL) ON COMMIT DROP`); err != nil {
				return err
			}
		}
		var previous [digestBytes]byte
		var havePrevious bool
		n, err := tx.CopyFrom(ctx, table, []string{"sha256", "catalog_id", "identities", "truncated"}, pgx.CopyFromFunc(func() ([]any, error) {
			row, err := next()
			if errors.Is(err, io.EOF) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			if havePrevious && bytes.Compare(previous[:], row.SHA256[:]) >= 0 {
				return nil, errors.New("known hash stream contains an unsorted or repeated digest")
			}
			previous, havePrevious = row.SHA256, true
			payload, err := json.Marshal(row.Identities)
			if err != nil {
				return nil, err
			}
			return []any{row.SHA256[:], id, payload, row.Truncated}, nil
		}))
		if err != nil {
			return err
		}
		if n != catalog.N {
			return fmt.Errorf("copied %d known hashes, expected %d", n, catalog.N)
		}
		if !existing {
			return nil
		}
		if _, err := tx.Exec(ctx, `ALTER TABLE pg_temp.known_hash_stage ADD PRIMARY KEY (sha256);
			ANALYZE pg_temp.known_hash_stage`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO known_hashes AS h (sha256, catalog_id, identities, truncated)
			SELECT s.sha256, s.catalog_id, s.identities, s.truncated FROM pg_temp.known_hash_stage s
			LEFT JOIN known_hashes existing ON existing.sha256=s.sha256 AND existing.catalog_id=s.catalog_id
			WHERE existing.sha256 IS NULL OR (existing.identities, existing.truncated) IS DISTINCT FROM (s.identities, s.truncated)
			ORDER BY s.sha256
			ON CONFLICT (sha256, catalog_id) DO UPDATE
			SET identities=excluded.identities, truncated=excluded.truncated
			WHERE (h.identities, h.truncated) IS DISTINCT FROM (excluded.identities, excluded.truncated)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM known_hashes h WHERE h.catalog_id=$1
			AND NOT EXISTS (SELECT 1 FROM pg_temp.known_hash_stage s WHERE s.sha256=h.sha256)`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE known_hash_catalogs SET release=$2,snapshot=$3,provenance=$4,n=$5 WHERE id=$1`,
			id, catalog.Release, catalog.Snapshot[:], catalog.Provenance, catalog.N)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("import %s/%s: %w", catalog.Source, catalog.Dataset, err)
	}
	return unchanged, nil
}
