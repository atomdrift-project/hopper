package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper/pkgparse"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const knownHashSightingDDL = `CREATE TABLE known_hash_architectures (
	id smallint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	name text NOT NULL UNIQUE
);
CREATE TABLE known_hash_publishers (
	id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	name text NOT NULL UNIQUE
);
CREATE TABLE known_hash_catalog_releases (
	id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	catalog_id integer NOT NULL REFERENCES known_hash_catalogs(id),
	release text NOT NULL,
	snapshot bytea CHECK (octet_length(snapshot) = 32),
	UNIQUE NULLS NOT DISTINCT (catalog_id, release, snapshot)
);
CREATE TABLE known_hash_sightings (
	size_bytes bigint CHECK (size_bytes >= 0),
	catalog_release_id integer NOT NULL,
	publisher_id integer,
	evidenced_on date,
	architecture_id smallint,
	active boolean NOT NULL,
	sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
	file_name text,
	download_url text,
	purl text,
	product text,
	version text
);`

// Build the index and validate the references after the initial bulk load.
const finishKnownHashSightings = `ALTER TABLE known_hash_sightings ADD PRIMARY KEY (sha256),
	ADD FOREIGN KEY (catalog_release_id) REFERENCES known_hash_catalog_releases(id),
	ADD FOREIGN KEY (publisher_id) REFERENCES known_hash_publishers(id),
	ADD FOREIGN KEY (architecture_id) REFERENCES known_hash_architectures(id);
CREATE INDEX known_hash_sightings_release ON known_hash_sightings USING brin (catalog_release_id);`

const lockKnownHashImport = `SELECT pg_advisory_xact_lock(hashtext('hopper.known_hashes')::bigint)`

// A logical subscriber can have the new tables before the initial table sync
// completes. Keep serving the legacy catalog until all its dependencies apply.
const compactKnownHashesReady = `NOT EXISTS (
	SELECT 1 FROM pg_catalog.pg_subscription_rel AS s
	WHERE s.srrelid = to_regclass('samples') AND EXISTS (
		SELECT 1 FROM unnest(ARRAY['known_hash_catalogs', 'known_hash_catalog_releases',
			'known_hash_architectures', 'known_hash_publishers', 'known_hash_sightings']) AS t(name)
		WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_subscription_rel r
			WHERE r.srsubid=s.srsubid AND r.srrelid=to_regclass(t.name) AND r.srsubstate='r')
	)
)`

// KnownHashMatches reads one retained sighting from the digest index. A caller
// can also check corpus/sighting precedence in the same database snapshot.
func (st *Store) KnownHashMatches(ctx context.Context, digest []byte, checkPrecedence bool) ([]KnownHashMatch, bool, error) {
	const query = `SELECT g.ready, h.sha256 IS NOT NULL, coalesce(h.active,false), h.evidenced_on,
		coalesce(c.source,''), coalesce(c.dataset,''), coalesce(r.release,''),
		coalesce(h.file_name,''), h.size_bytes, coalesce(h.product,''), coalesce(h.version,''),
		coalesce(p.name,''), coalesce(a.name,''), coalesce(h.download_url,''), coalesce(h.purl,''),
		h.sha256 IS NOT NULL AND $2::boolean AND
			(EXISTS (SELECT 1 FROM samples WHERE sha256=$1)
			 OR EXISTS (SELECT 1 FROM sightings WHERE subject=encode($1,'hex')))
		FROM (SELECT ` + compactKnownHashesReady + ` AS ready) g
		LEFT JOIN known_hash_sightings h ON g.ready AND h.sha256=$1
		LEFT JOIN known_hash_catalog_releases r ON r.id=h.catalog_release_id
		LEFT JOIN known_hash_catalogs c ON c.id=r.catalog_id
		LEFT JOIN known_hash_architectures a ON a.id=h.architecture_id
		LEFT JOIN known_hash_publishers p ON p.id=h.publisher_id`
	var m KnownHashMatch
	var id ReferenceIdentity
	var ready, found, blocked bool
	err := st.pool.QueryRow(ctx, query, digest, checkPrecedence).Scan(
		&ready, &found, &m.Active, &m.FirstEvidencedOn, &m.Source, &m.Dataset, &m.Release,
		&id.FileName, &id.Size, &id.Product, &id.ProductVersion, &id.Publisher, &id.Architecture,
		&id.DownloadURL, &id.PURL, &blocked)
	var pgErr *pgconn.PgError
	if (err == nil && !ready) || (errors.As(err, &pgErr) && (pgErr.Code == "42P01" || pgErr.Code == "42703")) {
		return st.legacyKnownHashMatches(ctx, digest, checkPrecedence)
	}
	if err != nil || !found {
		return nil, false, err
	}
	if id != (ReferenceIdentity{}) {
		if id.Product == "" && id.PURL != "" && m.Source != "deps-dev" {
			id.Product = simplePURLName(id.PURL)
		}
		if id.ProductVersion == "" {
			id.ProductVersion = pkgparse.PURLVersion(id.PURL)
		}
		m.Identities = []ReferenceIdentity{id}
		m.IdentityEvidencedOn, m.IdentityRelease = m.FirstEvidencedOn, m.Release
	}
	return []KnownHashMatch{m}, blocked, nil
}

// ReplaceKnownHashes atomically publishes the verified snapshot. The immutable
// release on a retained sighting records where the evidence was first supplied.
func (st *Store) ReplaceKnownHashes(ctx context.Context, catalog KnownHashCatalog, next func() (KnownHash, error)) (bool, error) {
	return st.replaceKnownHashes(ctx, catalog, next, false)
}

// ReplayKnownHashes also processes an already imported snapshot, for example to
// recover an identity discarded by the previous storage format.
func (st *Store) ReplayKnownHashes(ctx context.Context, catalog KnownHashCatalog, next func() (KnownHash, error)) (bool, error) {
	return st.replaceKnownHashes(ctx, catalog, next, true)
}

func (st *Store) replaceKnownHashes(ctx context.Context, catalog KnownHashCatalog, next func() (KnownHash, error), replay bool) (bool, error) {
	if catalog.Source == "" || catalog.Dataset == "" || catalog.Release == "" ||
		catalog.N <= 0 || !json.Valid(catalog.Provenance) {
		return false, errors.New("incomplete known hash catalog")
	}
	var unchanged bool
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, lockKnownHashImport); err != nil {
			return err
		}
		created, err := createKnownHashSightings(ctx, tx, false)
		if err != nil {
			return err
		}
		var catalogID int32
		var snapshot []byte
		existing := true
		err = tx.QueryRow(ctx, `SELECT id, snapshot FROM known_hash_catalogs WHERE source=$1 AND dataset=$2`,
			catalog.Source, catalog.Dataset).Scan(&catalogID, &snapshot)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			existing = false
			err = tx.QueryRow(ctx, `INSERT INTO known_hash_catalogs (id,source,dataset,release,snapshot,provenance,n)
				SELECT coalesce(max(id),0)+1,$1,$2,$3,$4,$5,$6 FROM known_hash_catalogs RETURNING id`,
				catalog.Source, catalog.Dataset, catalog.Release, catalog.Snapshot[:], catalog.Provenance, catalog.N).Scan(&catalogID)
			if err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			if !created && !replay && bytes.Equal(snapshot, catalog.Snapshot[:]) {
				unchanged = true
				return nil
			}
		}
		var releaseID int32
		if err := tx.QueryRow(ctx, `INSERT INTO known_hash_catalog_releases (catalog_id,release,snapshot)
			VALUES ($1,$2,$3) ON CONFLICT (catalog_id,release,snapshot) DO UPDATE SET release=excluded.release RETURNING id`,
			catalogID, catalog.Release, catalog.Snapshot[:]).Scan(&releaseID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, knownHashStageDDL); err != nil {
			return err
		}
		n, err := copyKnownHashStage(ctx, tx, catalog.Source, releaseID, next)
		if err != nil {
			return err
		}
		if n != catalog.N {
			return fmt.Errorf("copied %d known hashes, expected %d", n, catalog.N)
		}
		if err := loadKnownHashDictionaries(ctx, tx); err != nil {
			return err
		}
		if created {
			if _, err := tx.Exec(ctx, insertKnownHashSightings+sortedKnownHashStage+";"+finishKnownHashSightings); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(ctx, `ALTER TABLE pg_temp.known_hash_stage ADD PRIMARY KEY (sha256);
				ANALYZE pg_temp.known_hash_stage`); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, insertKnownHashSightings+filterKnownHashSightings+sortedKnownHashStage+mergeKnownHashSightings,
				catalogID, catalog.Source, catalog.Dataset); err != nil {
				return err
			}
			if existing {
				if _, err := tx.Exec(ctx, `UPDATE known_hash_sightings h SET active=activity.present
				FROM (SELECT h.sha256, s.sha256 IS NOT NULL AS present
					FROM known_hash_catalog_releases r JOIN known_hash_sightings h ON h.catalog_release_id=r.id
					LEFT JOIN pg_temp.known_hash_stage s ON s.sha256=h.sha256
					WHERE r.catalog_id=$1 AND h.active IS DISTINCT FROM (s.sha256 IS NOT NULL)) activity
				WHERE h.sha256=activity.sha256`, catalogID); err != nil {
					return err
				}
			}
		}
		_, err = tx.Exec(ctx, `UPDATE known_hash_catalogs SET release=$2,snapshot=$3,provenance=$4,n=$5 WHERE id=$1`,
			catalogID, catalog.Release, catalog.Snapshot[:], catalog.Provenance, catalog.N)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("import %s/%s: %w", catalog.Source, catalog.Dataset, err)
	}
	return unchanged, nil
}

func copyKnownHashStage(
	ctx context.Context, tx pgx.Tx, source string, releaseID int32, next func() (KnownHash, error),
) (int64, error) {
	var previous [digestBytes]byte
	var havePrevious bool
	var streamErr error
	n, err := tx.CopyFrom(ctx, knownHashStage, knownHashStageColumns, pgx.CopyFromFunc(func() ([]any, error) {
		row, err := next()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				streamErr = err
			}
			return nil, nil
		}
		if havePrevious && bytes.Compare(previous[:], row.SHA256[:]) >= 0 {
			streamErr = errors.New("known hash stream contains an unsorted or repeated digest")
			return nil, nil
		}
		previous, havePrevious = row.SHA256, true
		if len(row.Identities) > 1 {
			streamErr = errors.New("known hash import expects at most one representative identity")
			return nil, nil
		}
		var id ReferenceIdentity
		if len(row.Identities) == 1 {
			id = row.Identities[0]
		}
		compactReferenceIdentity(source, &id)
		return stageSighting(row.SHA256[:], releaseID, true, row.EvidencedOn, &id), nil
	}))
	// Finish the COPY framing before reporting an input error. A callback
	// error before pgx sends the header can mask the original error.
	if streamErr != nil {
		return 0, streamErr
	}
	return n, err
}

func createKnownHashSightings(ctx context.Context, tx pgx.Tx, migrate bool) (bool, error) {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('known_hash_sightings') IS NOT NULL`).Scan(&exists); err != nil || exists {
		return false, err
	}
	if err := tx.QueryRow(ctx, `SELECT to_regclass('known_hashes') IS NOT NULL`).Scan(&exists); err != nil {
		return false, err
	}
	if !exists {
		if _, err := tx.Exec(ctx, knownHashesDDL); err != nil {
			return false, err
		}
	}
	if !migrate {
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM known_hashes)`).Scan(&exists); err != nil {
			return false, err
		}
		if exists {
			return false, errors.New("legacy known hashes found; run hopper import-known-hashes --compact-existing first")
		}
	}
	_, err := tx.Exec(ctx, knownHashSightingDDL)
	return err == nil, err
}

const knownHashStageDDL = `CREATE TEMP TABLE known_hash_stage (
	sha256 bytea NOT NULL, catalog_release_id integer NOT NULL, active boolean NOT NULL,
	evidenced_on date, file_name text, size_bytes bigint, publisher text, architecture text,
	download_url text, purl text, product text, version text
) ON COMMIT DROP;`

var (
	knownHashStage        = pgx.Identifier{"pg_temp", "known_hash_stage"}
	knownHashStageColumns = []string{
		"sha256", "catalog_release_id", "active", "evidenced_on",
		"file_name", "size_bytes", "publisher", "architecture", "download_url", "purl", "product", "version",
	}
)

func stageSighting(digest []byte, release int32, active bool, evidencedOn *time.Time, id *ReferenceIdentity) []any {
	return []any{
		digest, release, active, evidencedOn, knownHashText(id.FileName), id.Size, knownHashText(id.Publisher),
		knownHashText(id.Architecture), knownHashText(id.DownloadURL), knownHashText(id.PURL),
		knownHashText(id.Product), knownHashText(id.ProductVersion),
	}
}

func knownHashText(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func loadKnownHashDictionaries(ctx context.Context, tx pgx.Tx) error {
	// Filter existing names before INSERT so a recurring value does not
	// consume another ID, especially for the smallint architecture sequence.
	_, err := tx.Exec(ctx, `INSERT INTO known_hash_architectures (name)
		SELECT DISTINCT s.architecture FROM pg_temp.known_hash_stage s
		LEFT JOIN known_hash_architectures a ON a.name=s.architecture WHERE s.architecture IS NOT NULL AND a.id IS NULL;
		INSERT INTO known_hash_publishers (name)
		SELECT DISTINCT s.publisher FROM pg_temp.known_hash_stage s
		LEFT JOIN known_hash_publishers p ON p.name=s.publisher WHERE s.publisher IS NOT NULL AND p.id IS NULL;`)
	return err
}

const insertKnownHashSightings = `INSERT INTO known_hash_sightings AS h
	(sha256,catalog_release_id,active,evidenced_on,file_name,size_bytes,publisher_id,architecture_id,download_url,purl,product,version)
	SELECT s.sha256,s.catalog_release_id,s.active,s.evidenced_on,s.file_name,s.size_bytes,p.id,a.id,s.download_url,s.purl,s.product,s.version
	FROM pg_temp.known_hash_stage s
	LEFT JOIN known_hash_architectures a ON a.name=s.architecture
	LEFT JOIN known_hash_publishers p ON p.name=s.publisher`

const sortedKnownHashStage = ` ORDER BY s.sha256`

// The import advisory lock serializes selection and publication. Exclude
// losing candidates before the upsert so a routine refresh does not acquire
// tuple locks for every digest the database already holds.
const filterKnownHashSightings = `
	LEFT JOIN known_hash_sightings old ON old.sha256=s.sha256
	LEFT JOIN known_hash_catalog_releases r ON r.id=old.catalog_release_id
	LEFT JOIN known_hash_catalogs c ON c.id=r.catalog_id
	WHERE old.sha256 IS NULL
		OR coalesce(s.evidenced_on,'infinity') < coalesce(old.evidenced_on,'infinity')
		OR (s.evidenced_on IS NOT DISTINCT FROM old.evidenced_on AND (
			($2::text COLLATE "C", $3::text COLLATE "C") < (c.source COLLATE "C", c.dataset COLLATE "C")
			OR (r.catalog_id=$1 AND r.snapshot IS NULL
				AND num_nonnulls(old.file_name,old.size_bytes,old.publisher_id,old.architecture_id,
					old.download_url,old.purl,old.product,old.version)=0
				AND num_nonnulls(s.file_name,s.size_bytes,s.publisher,s.architecture,s.download_url,s.purl,s.product,s.version)>0)))`

const mergeKnownHashSightings = `
	ON CONFLICT (sha256) DO UPDATE SET catalog_release_id=excluded.catalog_release_id, active=true,
		evidenced_on=excluded.evidenced_on, file_name=excluded.file_name, size_bytes=excluded.size_bytes,
		publisher_id=excluded.publisher_id, architecture_id=excluded.architecture_id, download_url=excluded.download_url,
		purl=excluded.purl, product=excluded.product, version=excluded.version`

func compactReferenceIdentity(source string, id *ReferenceIdentity) {
	rawArch := id.Architecture
	id.Architecture = knownHashArchitecture(source, rawArch)
	id.Publisher = strings.TrimSpace(id.Publisher)
	switch id.ApplicationType {
	case "base", "iso", "windows-binary", "windows-update-payload":
		if id.Product == "" && id.OperatingSystem != "" {
			id.Product = id.OperatingSystem
			if id.ProductVersion == "" {
				id.ProductVersion = id.OSVersion
			}
		}
	default:
		// The operating system is context for other types of artifacts.
	}
	if id.PURL == "" && id.ProductVersion != "" {
		id.PURL = knownHashPURL(source, rawArch, id)
		if id.PURL != "" && (source == "deps-dev" || simplePURLName(id.PURL) == id.Product) {
			id.Product = ""
		}
	}
	if id.PURL != "" && pkgparse.PURLVersion(id.PURL) == id.ProductVersion {
		id.ProductVersion = ""
	}
}

func knownHashPURL(source, rawArch string, id *ReferenceIdentity) string {
	var ecosystem, name, arch string
	switch source {
	case "deps-dev":
		ecosystem, name, _ = strings.Cut(id.Product, ":")
	case "pypi", "rubygems", "crates", "hackage", "conda":
		ecosystem, name = source, id.Product
	case "debian", "ubuntu", "arch":
		ecosystem, name = source, id.Product
		if id.Architecture != "" && !strings.ContainsAny(rawArch, " +,&?#=") {
			arch = rawArch
		}
	default:
		return ""
	}
	purl, _ := pkgparse.SourcePURL(ecosystem, "", name, id.ProductVersion, arch)
	return purl
}

// simplePURLName recognizes a bare package name as written in the URL. Keep
// the supplied product label when the PURL uses a different spelling.
func simplePURLName(purl string) string {
	base, _, _ := strings.Cut(pkgparse.VersionlessPURL(purl), "?")
	if slash := strings.LastIndexByte(base, '/'); slash >= 0 {
		return pkgparse.DecodeVersion(base[slash+1:])
	}
	return ""
}
