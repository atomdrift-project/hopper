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
// claim naming the real release could match those rows. These two methods are
// the repair: page the candidates, write the corrections.

// VersionRow is a file whose stored release a repair may correct.
type VersionRow struct {
	Version string // as stored
	Name    string // the package name the producer's sidecar claims, if any
	Path    string // one place the file is, for its filename and layout
	Label   string
	ID      int64
}

// VersionCandidates reads the files among the next limit ids past after whose
// stored version holds a separator — the only shape a name tail glued onto a
// version can take — together with one path each. It returns them and the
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
	rows, err := st.pool.Query(ctx, `SELECT s.id, s.version, coalesce(s.provenance->'package'->>'name', ''), l.path, s.label::text
		FROM samples s
		CROSS JOIN LATERAL (SELECT path FROM locations WHERE sample_id = s.id ORDER BY path LIMIT 1) l
		WHERE s.id > $1 AND s.id <= $2 AND (s.version LIKE '%-%' OR s.version LIKE '%\_%')
		ORDER BY s.id`, after, *last)
	if err != nil {
		return nil, after, fmt.Errorf("store: version candidates: %w", err)
	}
	got, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (VersionRow, error) {
		var v VersionRow
		err := r.Scan(&v.ID, &v.Version, &v.Name, &v.Path, &v.Label)
		return v, err
	})
	if err != nil {
		return nil, after, fmt.Errorf("store: version candidates: %w", err)
	}
	return got, *last, nil
}

// VersionFix replaces one file's stored version.
type VersionFix struct {
	From, To string
	ID       int64
}

// SetVersions writes the fixes whose row still holds From, so a writer that
// changed the version since it was read wins, and then marks the files a
// sighting now names, as ingest does for a file newly given a release (see
// [Store.Cite]). Rows are taken in the order every writer takes them, by
// digest. It returns how many it changed.
func (st *Store) SetVersions(ctx context.Context, fixes []VersionFix) (int64, error) {
	if len(fixes) == 0 {
		return 0, nil
	}
	ids, from, to := make([]int64, len(fixes)), make([]string, len(fixes)), make([]string, len(fixes))
	for i, f := range fixes {
		ids[i], from[i], to[i] = f.ID, f.From, f.To
	}
	rows, err := st.pool.Query(ctx, `UPDATE samples s SET version = k.version FROM (
			SELECT s.id, f.version FROM samples s
			JOIN unnest($1::bigint[], $2::text[], $3::text[]) AS f(id, stored, version) ON f.id = s.id
			WHERE s.version = f.stored
			ORDER BY s.sha256 FOR NO KEY UPDATE OF s) k
		WHERE s.id = k.id
		RETURNING s.id`, ids, from, to)
	if err != nil {
		return 0, fmt.Errorf("store: set versions: %w", err)
	}
	changed, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, fmt.Errorf("store: set versions: %w", err)
	}
	if err := st.cite(ctx, changed); err != nil {
		return int64(len(changed)), fmt.Errorf("store: set versions: %w", err)
	}
	return int64(len(changed)), nil
}
