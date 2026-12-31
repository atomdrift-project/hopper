package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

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
	first_evidenced_on date,
	identity_evidenced_on date,
	identity_release text,
	identity_rank smallint NOT NULL DEFAULT 0,
	active boolean NOT NULL DEFAULT true,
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
	PURL            string `json:"purl,omitempty"`
	ProductVersion  string `json:"product_version,omitempty"`
	Publisher       string `json:"publisher,omitempty"`
	OperatingSystem string `json:"operating_system,omitempty"`
	OSVersion       string `json:"os_version,omitempty"`
	Language        string `json:"language,omitempty"`
	ApplicationType string `json:"application_type,omitempty"`
	Architecture    string `json:"architecture,omitempty"`
	DownloadURL     string `json:"download_url,omitempty"`
	Build           string `json:"build,omitempty"`
	Update          string `json:"update,omitempty"`
	Device          string `json:"device,omitempty"`
	Prerequisite    string `json:"prerequisite_build,omitempty"`
	VersionDate     string `json:"version_published_on,omitempty"`
}

// KnownHash holds one digest and at most one source identity.
type KnownHash struct {
	EvidencedOn *time.Time // UTC date of the selected identity in the input snapshot
	Identities  []ReferenceIdentity
	SHA256      [digestBytes]byte
	Truncated   bool
}

// KnownHashMatch supplies identity together with its source and release.
type KnownHashMatch struct {
	FirstEvidencedOn         *time.Time
	IdentityEvidencedOn      *time.Time
	Source, Dataset, Release string
	IdentityRelease          string
	Identities               []ReferenceIdentity
	Active                   bool
	Truncated                bool
}

// legacyKnownHashMatches serves tables from before single-sighting storage.
func (st *Store) legacyKnownHashMatches(ctx context.Context, digest []byte, checkPrecedence bool) ([]KnownHashMatch, bool, error) {
	const query = `SELECT c.source, c.dataset, c.release, h.identities, h.truncated, %s,
		$2::boolean AND (EXISTS (SELECT 1 FROM samples WHERE sha256 = $1)
			OR EXISTS (SELECT 1 FROM sightings WHERE subject = encode($1, 'hex')))
		FROM known_hashes h JOIN known_hash_catalogs c ON c.id = h.catalog_id
		WHERE h.sha256 = $1 %s ORDER BY c.source, c.dataset`
	const fields = `h.first_evidenced_on, h.identity_evidenced_on, coalesce(h.identity_release,c.release), h.active`
	const visible = `AND (h.active OR ((h.first_evidenced_on IS NOT NULL OR h.identities NOT IN ('[]'::bytea,'null'::bytea))
		AND EXISTS (SELECT 1 FROM known_hashes a WHERE a.sha256=h.sha256 AND a.active)))`
	rows, err := st.pool.Query(ctx, fmt.Sprintf(query, fields, visible), digest, checkPrecedence)
	var schemaErr *pgconn.PgError
	if errors.As(err, &schemaErr) && schemaErr.Code == "42703" {
		rows, err = st.pool.Query(ctx, fmt.Sprintf(query, "NULL::date, NULL::date, c.release, true", ""), digest, checkPrecedence)
	}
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
		if err := rows.Scan(&m.Source, &m.Dataset, &m.Release, &raw, &m.Truncated,
			&m.FirstEvidencedOn, &m.IdentityEvidencedOn, &m.IdentityRelease, &m.Active, &blocked); err != nil {
			return nil, false, err
		}
		if err := json.Unmarshal(raw, &m.Identities); err != nil {
			return nil, false, fmt.Errorf("read %s known hash identity: %w", m.Source, err)
		}
		matches = append(matches, m)
	}
	return matches, blocked, rows.Err()
}
