package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// A file's download URL can contradict the release it is filed under
// (pkgparse.ServedVersion). Intake settles that for new files; these methods
// find the ones stored before it did. SetVersions corrects a file's own release
// and DropReleases removes a further one.

// Misfetched is a file whose URL may name another release than one it is filed
// under. The SQL that picks them is coarse: the caller reads the URL.
type Misfetched struct {
	FetchedAt   *time.Time
	SHA256      string
	Name        string // the package URL, without its version
	Version     string // the release it is filed under
	URL         string
	Label       string
	LabelSource string
	ID          int64
}

// misfetchedURL holds where URL s.url is one pkgparse.ServedVersion reads, for
// a package n of that registry, and does not spell the version given.
func misfetchedURL(version string) string {
	return `(CASE
		WHEN n.name LIKE 'pkg:npm/%' THEN s.url LIKE '%/-/%.tgz'
			AND right(s.url, length(` + version + `) + 5) <> '-' || ` + version + ` || '.tgz'
		WHEN n.name LIKE 'pkg:pypi/%' THEN (s.url LIKE '%.whl' OR s.url LIKE '%.tar.gz')
			AND strpos(s.url, '-' || ` + version + ` || '-') = 0 AND strpos(s.url, '-' || ` + version + ` || '.tar.gz') = 0
		WHEN n.name LIKE 'pkg:vscode-extension/%' THEN s.url LIKE 'https://open-vsx.org/api/%'
			AND strpos(s.url, '/' || ` + version + ` || '/') = 0
		ELSE false END)`
}

const misfetchedColumns = `s.id, encode(s.sha256, 'hex'), n.name, s.url, s.label::text, coalesce(s.label_source, ''), s.fetched_at`

// MisfetchedFiles reads the files among the next limit ids past after whose
// own release their URL may contradict. It returns them and the last id it
// read, which is after when no id is left.
func (st *Store) MisfetchedFiles(ctx context.Context, after int64, limit int) ([]Misfetched, int64, error) {
	var last *int64
	if err := st.pool.QueryRow(ctx, `SELECT max(id) FROM (SELECT id FROM samples WHERE id > $1 ORDER BY id LIMIT $2) p`,
		after, limit).Scan(&last); err != nil {
		return nil, after, fmt.Errorf("store: misfetched files: %w", err)
	}
	if last == nil {
		return nil, after, nil
	}
	got, err := st.misfetched(ctx, `SELECT `+misfetchedColumns+`, s.version
		FROM samples s JOIN names n ON n.id = s.name_id
		WHERE s.id > $1 AND s.id <= $2 AND s.version <> '' AND s.url <> '' AND `+misfetchedURL("s.version")+`
		ORDER BY s.id`, after, *last)
	if err != nil {
		return nil, after, fmt.Errorf("store: misfetched files: %w", err)
	}
	return got, *last, nil
}

// MisfetchedReleases reads the further releases files are filed under
// (sample_releases) that their URLs may contradict.
func (st *Store) MisfetchedReleases(ctx context.Context) ([]Misfetched, error) {
	got, err := st.misfetched(ctx, `SELECT `+misfetchedColumns+`, r.version
		FROM sample_releases r JOIN samples s ON s.id = r.sample_id JOIN names n ON n.id = r.name_id
		WHERE s.url <> '' AND `+misfetchedURL("r.version")+`
		ORDER BY s.id, r.version`)
	if err != nil {
		return nil, fmt.Errorf("store: misfetched releases: %w", err)
	}
	return got, nil
}

// misfetched runs query in a read-only transaction.
func (st *Store) misfetched(ctx context.Context, query string, args ...any) ([]Misfetched, error) {
	var got []Misfetched
	err := pgx.BeginTxFunc(ctx, st.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		got, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Misfetched, error) {
			var m Misfetched
			err := r.Scan(&m.ID, &m.SHA256, &m.Name, &m.URL, &m.Label, &m.LabelSource, &m.FetchedAt, &m.Version)
			return m, err
		})
		return err
	})
	return got, err
}

// DropReleases removes the further releases rows name (their ID, Name and
// Version), and any that repeats the release one of those files is itself filed
// under, as the right one does once SetVersions has corrected the file. It
// returns how many it removed.
func (st *Store) DropReleases(ctx context.Context, rows []Misfetched) (int64, error) {
	ids, names, versions := make([]int64, len(rows)), make([]string, len(rows)), make([]string, len(rows))
	for i := range rows {
		ids[i], names[i], versions[i] = rows[i].ID, rows[i].Name, rows[i].Version
	}
	tag, err := st.pool.Exec(ctx, `WITH k AS (
			SELECT n.id AS name_id, f.version, f.id AS sample_id
			FROM unnest($1::bigint[], $2::text[], $3::text[]) AS f(id, name, version) JOIN names n ON n.name = f.name
			UNION SELECT name_id, version, id FROM samples WHERE id = ANY ($1))
		DELETE FROM sample_releases r USING k WHERE (r.name_id, r.version, r.sample_id) = (k.name_id, k.version, k.sample_id)`,
		ids, names, versions)
	if err != nil {
		return 0, fmt.Errorf("store: drop releases: %w", err)
	}
	return tag.RowsAffected(), nil
}
