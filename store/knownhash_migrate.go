package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const legacySightingBatch = 32768

type legacyHashCatalog struct {
	releases                 map[string]int32
	source, dataset, release string
}

type legacyHashSighting struct {
	catalog         *legacyHashCatalog
	release         *string
	date            *time.Time
	digest, payload []byte
	active          bool
}

// CompactKnownHashes copies the legacy catalog into the single-sighting table.
// Readers keep using the legacy table until this transaction commits. Leave
// the old data available for replica catch-up and verification.
func (st *Store) CompactKnownHashes(ctx context.Context) (int64, error) {
	var n int64
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, lockKnownHashImport); err != nil {
			return err
		}
		created, err := createKnownHashSightings(ctx, tx, true)
		if err != nil || !created {
			return err
		}
		// Read older tables without locking them for a schema change.
		var dated bool
		if err := tx.QueryRow(ctx, `SELECT count(*)=4 FROM pg_attribute
			WHERE attrelid='known_hashes'::regclass AND NOT attisdropped
			AND attname IN ('first_evidenced_on','identity_evidenced_on','identity_release','active')`).Scan(&dated); err != nil {
			return err
		}
		releases := `SELECT id,release FROM known_hash_catalogs`
		fields := `true,NULL::date,NULL::text,identities`
		if dated {
			releases += ` UNION SELECT catalog_id,identity_release FROM known_hashes WHERE identity_release IS NOT NULL`
			fields = `active,first_evidenced_on,identity_release,
				CASE WHEN first_evidenced_on IS NULL OR first_evidenced_on=identity_evidenced_on THEN identities END`
		}
		if _, err := tx.Exec(ctx, knownHashStageDDL+`
			INSERT INTO known_hash_catalog_releases (catalog_id,release) `+releases); err != nil {
			return err
		}
		catalogs, err := legacyHashCatalogs(ctx, tx)
		if err != nil {
			return err
		}
		// The legacy primary key provides this order. Choose one winner per
		// digest while streaming to avoid sorting the corpus by evidence date.
		if _, err := tx.Exec(ctx, `DECLARE known_hash_legacy NO SCROLL CURSOR FOR
			SELECT sha256,catalog_id,`+fields+` FROM known_hashes ORDER BY sha256,catalog_id`); err != nil {
			return err
		}
		batch := make([][]any, 0, legacySightingBatch)
		var pending legacyHashSighting
		for {
			rows, done, err := readLegacySightings(ctx, tx, batch[:0], catalogs, &pending)
			if err != nil {
				return err
			}
			batch = rows
			if len(batch) != 0 {
				if err := loadLegacySightings(ctx, tx, batch); err != nil {
					return err
				}
				n += int64(len(batch))
			}
			if done {
				break
			}
		}
		_, err = tx.Exec(ctx, `CLOSE known_hash_legacy;`+finishKnownHashSightings+` ANALYZE known_hash_sightings;`)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("compact known hashes: %w", err)
	}
	return n, nil
}

func legacyHashCatalogs(ctx context.Context, tx pgx.Tx) (map[int32]*legacyHashCatalog, error) {
	rows, err := tx.Query(ctx, `SELECT c.id,c.source,c.dataset,c.release,r.id,r.release
		FROM known_hash_catalogs c JOIN known_hash_catalog_releases r ON r.catalog_id=c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	catalogs := make(map[int32]*legacyHashCatalog)
	for rows.Next() {
		var catalogID, releaseID int32
		var source, dataset, current, release string
		if err := rows.Scan(&catalogID, &source, &dataset, &current, &releaseID, &release); err != nil {
			return nil, err
		}
		catalog := catalogs[catalogID]
		if catalog == nil {
			catalog = &legacyHashCatalog{source: source, dataset: dataset, release: current, releases: make(map[string]int32)}
			catalogs[catalogID] = catalog
		}
		catalog.releases[release] = releaseID
	}
	return catalogs, rows.Err()
}

func readLegacySightings(ctx context.Context, tx pgx.Tx, batch [][]any, catalogs map[int32]*legacyHashCatalog,
	pending *legacyHashSighting,
) (sightings [][]any, done bool, err error) {
	rows, err := tx.Query(ctx, fmt.Sprintf(`FETCH FORWARD %d FROM known_hash_legacy`, legacySightingBatch))
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var n int
	for rows.Next() {
		n++
		var s legacyHashSighting
		var catalogID int32
		if err := rows.Scan(&s.digest, &catalogID, &s.active, &s.date, &s.release, &s.payload); err != nil {
			return nil, false, err
		}
		s.catalog = catalogs[catalogID]
		if s.catalog == nil {
			return nil, false, fmt.Errorf("legacy hash %x refers to unknown catalog %d", s.digest, catalogID)
		}
		if pending.digest != nil {
			if bytes.Equal(s.digest, pending.digest) {
				if !s.earlierThan(*pending) {
					continue
				}
			} else {
				batch, err = pending.appendTo(batch)
				if err != nil {
					return nil, false, err
				}
			}
		}
		*pending = s
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	done = n < legacySightingBatch
	if done && pending.digest != nil {
		batch, err = pending.appendTo(batch)
	}
	return batch, done, err
}

func (s legacyHashSighting) earlierThan(other legacyHashSighting) bool {
	switch {
	case s.date != nil && other.date == nil:
		return true
	case s.date == nil && other.date != nil:
		return false
	case s.date != nil && !s.date.Equal(*other.date):
		return s.date.Before(*other.date)
	case s.catalog.source != other.catalog.source:
		return s.catalog.source < other.catalog.source
	default:
		return s.catalog.dataset < other.catalog.dataset
	}
}

func (s legacyHashSighting) appendTo(batch [][]any) ([][]any, error) {
	var id ReferenceIdentity
	if len(s.payload) > 0 {
		var identities [1]ReferenceIdentity
		if err := json.Unmarshal(s.payload, &identities); err != nil {
			return nil, fmt.Errorf("decode legacy %s identity for %x: %w", s.catalog.source, s.digest, err)
		}
		id = identities[0]
		compactReferenceIdentity(s.catalog.source, &id)
	}
	release := s.catalog.release
	if s.release != nil {
		release = *s.release
	}
	return append(batch, stageSighting(s.digest, s.catalog.releases[release], s.active, s.date, &id)), nil
}

func loadLegacySightings(ctx context.Context, tx pgx.Tx, batch [][]any) error {
	if _, err := tx.CopyFrom(ctx, knownHashStage, knownHashStageColumns, pgx.CopyFromRows(batch)); err != nil {
		return err
	}
	if err := loadKnownHashDictionaries(ctx, tx); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, insertKnownHashSightings+sortedKnownHashStage+"; TRUNCATE pg_temp.known_hash_stage")
	return err
}
