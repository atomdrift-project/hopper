package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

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
	ProductVersion  string `json:"product_version,omitempty"`
	Publisher       string `json:"publisher,omitempty"`
	OperatingSystem string `json:"operating_system,omitempty"`
	OSVersion       string `json:"os_version,omitempty"`
	Language        string `json:"language,omitempty"`
	ApplicationType string `json:"application_type,omitempty"`
	Architecture    string `json:"architecture,omitempty"`
	DownloadURL     string `json:"download_url,omitempty"`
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

// KnownHashMatches uses the digest-leading index for all sources. When a
// reference might supply a verdict, check corpus and sighting precedence in
// the same database snapshot as the matches.
func (st *Store) KnownHashMatches(ctx context.Context, digest []byte, checkPrecedence bool) ([]KnownHashMatch, bool, error) {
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
				identities bytea NOT NULL, truncated boolean NOT NULL,
				first_evidenced_on date, identity_evidenced_on date, identity_rank smallint NOT NULL) ON COMMIT DROP`); err != nil {
				return err
			}
		}
		var previous [digestBytes]byte
		var havePrevious bool
		columns := []string{
			"sha256", "catalog_id", "identities", "truncated",
			"first_evidenced_on", "identity_evidenced_on", "identity_rank",
		}
		n, err := tx.CopyFrom(ctx, table, columns, pgx.CopyFromFunc(func() ([]any, error) {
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
			if len(row.Identities) > 1 {
				return nil, errors.New("known hash import expects at most one representative identity")
			}
			var rank int16
			var identityDate *time.Time
			if len(row.Identities) == 1 {
				rank = row.Identities[0].rank()
				identityDate = row.EvidencedOn
			}
			payload, err := json.Marshal(row.Identities)
			if err != nil {
				return nil, err
			}
			return []any{row.SHA256[:], id, payload, row.Truncated, row.EvidencedOn, identityDate, rank}, nil
		}))
		if err != nil {
			return err
		}
		if n != catalog.N {
			return fmt.Errorf("copied %d known hashes, expected %d", n, catalog.N)
		}
		if !existing {
			if id == 1 {
				return nil
			}
			return pruneKnownIdentities(ctx, tx, id)
		}
		if _, err := tx.Exec(ctx, `ALTER TABLE pg_temp.known_hash_stage ADD PRIMARY KEY (sha256);
			ANALYZE pg_temp.known_hash_stage`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO known_hashes AS h
			(sha256, catalog_id, identities, truncated, first_evidenced_on, identity_evidenced_on, identity_rank, identity_release)
			SELECT s.sha256, s.catalog_id, m.*
			FROM pg_temp.known_hash_stage s
			JOIN known_hash_catalogs c ON c.id=s.catalog_id
			LEFT JOIN known_hashes old ON old.sha256=s.sha256 AND old.catalog_id=s.catalog_id
			CROSS JOIN LATERAL (SELECT old.identity_evidenced_on IS NOT NULL AND (
				s.identity_evidenced_on IS NULL OR old.identity_evidenced_on < s.identity_evidenced_on OR
				(old.identity_evidenced_on = s.identity_evidenced_on AND old.identity_rank > s.identity_rank)
			) AS keep_identity) k
			CROSS JOIN LATERAL (SELECT
				CASE WHEN k.keep_identity THEN old.identities ELSE s.identities END AS identities,
				CASE WHEN k.keep_identity THEN old.truncated OR s.truncated OR old.identities IS DISTINCT FROM s.identities
					ELSE s.truncated END AS truncated,
				least(s.first_evidenced_on, old.first_evidenced_on) AS first_evidenced_on,
				CASE WHEN k.keep_identity THEN old.identity_evidenced_on ELSE s.identity_evidenced_on END AS identity_evidenced_on,
				CASE WHEN k.keep_identity THEN old.identity_rank ELSE s.identity_rank END AS identity_rank,
				CASE WHEN k.keep_identity THEN coalesce(old.identity_release, nullif(c.release, $1)) END AS identity_release
			) m
			WHERE old.sha256 IS NULL OR NOT old.active OR
				(old.identities, old.truncated, old.first_evidenced_on, old.identity_evidenced_on, old.identity_rank, old.identity_release)
				IS DISTINCT FROM (m.identities, m.truncated, m.first_evidenced_on, m.identity_evidenced_on, m.identity_rank, m.identity_release)
			ORDER BY s.sha256
			ON CONFLICT (sha256, catalog_id) DO UPDATE SET active=true,
				identities=excluded.identities, truncated=excluded.truncated,
				first_evidenced_on=excluded.first_evidenced_on, identity_evidenced_on=excluded.identity_evidenced_on,
				identity_rank=excluded.identity_rank, identity_release=excluded.identity_release`, catalog.Release); err != nil {
			return err
		}
		// Withdrawn rows with a date preserve historical evidence. Only active
		// memberships qualify a digest for a catalog verdict or the hash count.
		if _, err := tx.Exec(ctx, `DELETE FROM known_hashes h
			WHERE h.catalog_id=$1 AND h.first_evidenced_on IS NULL
			AND (h.identities IN ('[]'::bytea,'null'::bytea) OR NOT EXISTS (
				SELECT 1 FROM known_hashes a WHERE a.sha256=h.sha256 AND a.catalog_id<>$1 AND a.active
			))
			AND NOT EXISTS (SELECT 1 FROM pg_temp.known_hash_stage s WHERE s.sha256=h.sha256)`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE known_hashes h SET active=false,
			identity_release=CASE WHEN h.identities NOT IN ('[]'::bytea,'null'::bytea) THEN coalesce(h.identity_release,c.release) END
			FROM known_hash_catalogs c WHERE h.catalog_id=$1 AND c.id=h.catalog_id AND h.active
			AND NOT EXISTS (SELECT 1 FROM pg_temp.known_hash_stage s WHERE s.sha256=h.sha256)`, id); err != nil {
			return err
		}
		if err := pruneKnownIdentities(ctx, tx, id); err != nil {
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

// pruneKnownIdentities keeps one payload across memberships of the same hash.
// The catalog import lock serializes changes to the winner.
func pruneKnownIdentities(ctx context.Context, tx pgx.Tx, catalogID int32) error {
	_, err := tx.Exec(ctx, `WITH shared_digests AS MATERIALIZED (
		SELECT DISTINCT a.sha256 FROM known_hashes a
		JOIN known_hashes b ON a.sha256=b.sha256 AND b.catalog_id<>a.catalog_id
		WHERE a.catalog_id=$1
		AND a.identities NOT IN ('[]'::bytea,'null'::bytea)
		AND b.identities NOT IN ('[]'::bytea,'null'::bytea)
	), ranked AS (
		SELECT h.sha256, h.catalog_id, row_number() OVER (
			PARTITION BY h.sha256 ORDER BY h.identity_evidenced_on NULLS LAST,
			h.identity_rank DESC, c.source COLLATE "C", c.dataset COLLATE "C"
		) AS position
		FROM shared_digests o JOIN known_hashes h USING (sha256)
		JOIN known_hash_catalogs c ON c.id=h.catalog_id
		WHERE h.identities NOT IN ('[]'::bytea,'null'::bytea)
	)
	UPDATE known_hashes h SET identities='[]'::bytea, identity_evidenced_on=NULL,
		identity_rank=0, identity_release=NULL
	FROM ranked r WHERE r.position>1 AND h.sha256=r.sha256 AND h.catalog_id=r.catalog_id`, catalogID)
	return err
}

func (i ReferenceIdentity) rank() int16 {
	var rank int16
	for _, present := range [...]bool{
		i.FileName != "" && i.Product != "" && i.Publisher != "",
		i.Product != "" && i.Publisher != "" && i.ProductVersion != "",
		i.FileName != "", i.Product != "", i.Publisher != "",
		i.ProductVersion != "", i.OperatingSystem != "", i.OSVersion != "",
	} {
		rank *= 2
		if present {
			rank++
		}
	}
	return rank
}
