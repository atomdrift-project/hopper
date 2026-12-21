package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// A sample row names one release, but the same bytes can ship in many: a
// tokenizer is shared by hundreds of models, a config is unchanged from one
// revision to the next, a wheel is uploaded again under another name. The
// sample keeps the first release to claim it; sample_releases holds the rest,
// so a release is found by its name whichever of its files were seen before.
//
// Only a release that a sidecar claims is recorded. One guessed from a path or
// a filename is not evidence that a package holds the file.

// sampleReleasesDDL makes the sample_releases table, for Upgrade; schema.sql
// spells the same table for a new database.
const sampleReleasesDDL = `CREATE TABLE sample_releases (
	name_id   bigint NOT NULL,
	version   text   NOT NULL,
	sample_id bigint NOT NULL,
	PRIMARY KEY (name_id, version, sample_id))
	WITH (autovacuum_vacuum_insert_scale_factor = 0.01)`

// claimsRelease reports whether a capture sidecar says what package its file
// came from.
func claimsRelease(sidecar []byte) bool {
	var claim struct {
		Package struct {
			PURL string `json:"purl"`
		} `json:"package"`
	}
	return json.Unmarshal(sidecar, &claim) == nil && claim.Package.PURL != ""
}

// AddRelease records that the file with digest sha256 is also in a release
// its sidecar claims (name, a package URL with or without its version, and
// version). It changes nothing when that is the file's own release, is
// recorded already, or is not a whole release, or when hopper has no such file.
func (st *Store) AddRelease(ctx context.Context, sha256, sidecar []byte, name, version string) error {
	name, version = NameOf(storable(name)), storable(version)
	if name == "" || version == "" || !claimsRelease(sidecar) {
		return nil
	}
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		if err := intern(ctx, tx, []string{name}); err != nil {
			return err
		}
		return addReleases(ctx, tx, []Arrival{{SHA256: sha256, Provenance: sidecar, Name: name, Version: version}})
	})
	if err != nil {
		return fmt.Errorf("store: add release: %w", err)
	}
	return nil
}

// addReleases records the releases that arrivals' sidecars claim and that are
// not the file's own. It follows the writes of the files and their names, and
// passes over an arrival whose file or name was refused there. Rows go in key
// order, and one already there is left out before the insert, so showing
// hopper a file again writes nothing.
func addReleases(ctx context.Context, tx pgx.Tx, arrivals []Arrival) error {
	var (
		shas            [][]byte
		names, versions []string
	)
	for i := range arrivals {
		a := &arrivals[i]
		if a.Name == "" || a.Version == "" || !claimsRelease(a.Provenance) {
			continue
		}
		shas, names, versions = append(shas, a.SHA256), append(names, NameOf(storable(a.Name))), append(versions, storable(a.Version))
	}
	if len(shas) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `WITH added AS (INSERT INTO sample_releases (name_id, version, sample_id)
		SELECT DISTINCT n.id, a.version, s.id
		FROM unnest($1::bytea[], $2::text[], $3::text[]) AS a(sha, name, version)
		JOIN names n ON n.name = a.name
		JOIN samples s ON s.sha256 = a.sha AND (s.name_id, s.version) IS DISTINCT FROM (n.id, a.version)
		LEFT JOIN sample_releases r ON (r.name_id, r.version, r.sample_id) = (n.id, a.version, s.id)
		WHERE r.sample_id IS NULL
		ORDER BY n.id, a.version, s.id
		ON CONFLICT DO NOTHING RETURNING sample_id)
		UPDATE samples s SET discovery_identity_ambiguous = true
		WHERE s.id IN (SELECT sample_id FROM added)
			AND s.acquired_independently AND s.discovery_identity_ambiguous IS DISTINCT FROM true`, shas, names, versions)
	if err != nil {
		return fmt.Errorf("releases: %w", err)
	}
	return nil
}
