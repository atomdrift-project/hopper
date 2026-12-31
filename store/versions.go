package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Ingest only ever fills an empty version (see sampleSet), so a version a
// walker once guessed wrong stays wrong however often the file is seen again.
// Walks before the forager layout marker (2026-09-07) split digit-bearing
// names jointly — @girs/abi-3.0's 4.7.0 was stored as "3.0-4.7.0" — and no
// claim naming the real release could match those rows. OpenBSD packages were
// another case: until 2026-12-19 forager named them by file, version and all,
// so there was no name to anchor a split on. Names were cut too: a Clojars
// library lost its group and a BSD port its category, which merged unrelated
// packages. These two methods are the repair: page the candidates, write the
// corrections.

// VersionRow is a file whose stored release a repair may correct.
type VersionRow struct {
	Version      string // as stored
	Name         string // the package name the producer's sidecar claims, if any
	PURL         string // the package URL it claims, else Filed
	Filed        string // the name it is stored under, if any
	Path         string // one place the file is, by a name that states a version if any does
	Label        string
	ID           int64
	Unidentified bool // no name or sidecar, with a single location
}

// VersionCandidates reads the files among the next limit ids past after whose
// stored version holds a separator — the only shape a name tail glued onto a
// version can take — or a PURL's escape, and every package of the stores whose
// names were cut or whose files are named for a tag or for another version than
// the one asked for, plus unnamed npm tarballs, with one path each. It returns them and the
// last id it read, which is after when no id is left.
func (st *Store) VersionCandidates(ctx context.Context, after int64, limit int) ([]VersionRow, int64, error) {
	var last *int64
	if err := st.pool.QueryRow(ctx, `SELECT max(id) FROM (SELECT id FROM samples WHERE id > $1 ORDER BY id LIMIT $2) p`,
		after, limit).Scan(&last); err != nil {
		return nil, after, fmt.Errorf("store: version candidates: %w", err)
	}
	if last == nil {
		return nil, after, nil
	}
	rows, err := st.pool.Query(ctx, `SELECT s.id, s.version, coalesce(s.provenance->'package'->>'name', ''),
			coalesce(nullif(s.provenance->'package'->>'purl', ''), n.name, ''), coalesce(n.name, ''), l.path, s.label::text,
			s.name_id IS NULL AND s.provenance IS NULL AND NOT EXISTS (
				SELECT 1 FROM locations other WHERE other.sample_id = s.id AND other.path <> l.path)
		FROM samples s
		LEFT JOIN names n ON n.id = s.name_id
		CROSS JOIN LATERAL (SELECT path FROM locations WHERE sample_id = s.id
			ORDER BY path !~ '[-_][0-9][^/]*$', path LIMIT 1) l
		WHERE s.id > $1 AND s.id <= $2 AND (s.version LIKE '%-%' OR s.version LIKE '%\_%' OR s.version LIKE '%\%%'
			OR (s.name_id IS NULL AND s.provenance IS NULL AND s.version <> ''
				AND l.path LIKE ANY (ARRAY['pending/forager/javascript/npmjs.org/_/%', 'incoming/forager/javascript/npmjs.org/_/%']))
			OR n.name LIKE ANY (ARRAY['pkg:brew/%', 'pkg:clojars/%', 'pkg:firefox/%', 'pkg:freebsd/%', 'pkg:github/%',
				'pkg:homebrew/%', 'pkg:netbsd/%', 'pkg:openbsd/%']))
		ORDER BY s.id`, after, *last)
	if err != nil {
		return nil, after, fmt.Errorf("store: version candidates: %w", err)
	}
	got, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (VersionRow, error) {
		var v VersionRow
		err := r.Scan(&v.ID, &v.Version, &v.Name, &v.PURL, &v.Filed, &v.Path, &v.Label, &v.Unidentified)
		return v, err
	})
	if err != nil {
		return nil, after, fmt.Errorf("store: version candidates: %w", err)
	}
	return got, *last, nil
}

// VersionFix replaces one file's stored version, and the name it is stored
// under when Name is set.
type VersionFix struct {
	From, To    string
	Name        string
	ID          int64
	MissingName bool // skip if another writer has supplied the identity
}

// SetVersions writes the fixes whose row still holds From, so a writer that
// changed the version since it was read wins. A file that the ledger no longer
// names in its corrected release loses its mark, and one a sighting now names is
// marked, as ingest does for a file newly given a release (see [Store.Cite]).
// Rows are taken in the order every writer takes them, by digest. It returns how
// many it changed.
func (st *Store) SetVersions(ctx context.Context, fixes []VersionFix) (int64, error) {
	if len(fixes) == 0 {
		return 0, nil
	}
	ids := make([]int64, len(fixes))
	missing := make([]bool, len(fixes))
	from, to, names := make([]string, len(fixes)), make([]string, len(fixes)), make([]string, len(fixes))
	for i, f := range fixes {
		missing[i] = f.MissingName
		ids[i], from[i], to[i], names[i] = f.ID, f.From, f.To, f.Name
	}
	var changed []int64
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		if err := intern(ctx, tx, names); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `UPDATE samples s SET version = k.version, name_id = coalesce(k.name_id, s.name_id) FROM (
				SELECT s.id, f.version, n.id AS name_id FROM samples s
				JOIN unnest($1::bigint[], $2::text[], $3::text[], $4::text[], $5::boolean[]) AS f(id, stored, version, name, missing) ON f.id = s.id
				LEFT JOIN names n ON n.name = f.name
				WHERE s.version = f.stored AND (NOT f.missing OR (s.name_id IS NULL AND s.provenance IS NULL))
				ORDER BY s.sha256 FOR NO KEY UPDATE OF s) k
			WHERE s.id = k.id
			RETURNING s.id`, ids, from, to, names, missing)
		if err != nil {
			return err
		}
		if changed, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE samples SET cited = false
			WHERE id = ANY ($1) AND cited AND NOT named(sha256, name_id, version)`, changed)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: set versions: %w", err)
	}
	if err := st.cite(ctx, changed); err != nil {
		return int64(len(changed)), fmt.Errorf("store: set versions: %w", err)
	}
	st.refile(ctx, changed)
	return int64(len(changed)), nil
}
