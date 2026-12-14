package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Until 2026-12-13 the walker read a ruled upload's path
// (good/foraged-promote/scan/pkg/cargo/…) as forager's grammar with the
// producer as runtime, so the package type came out as the feed, and every
// walk wrote it over the location's real one. The path of an upload names no
// feed, so a fixed walk leaves the wrong one alone (a NULL feed never
// overwrites, see locationSet). RestoreUploadFeeds is the repair.

// RestoreUploadFeeds reads the next limit locations past after below prefix —
// a ruled tree's upload coordinate tier, such as "good/foraged-promote/scan/pkg/",
// so the first segment past it is the package type — and finds those whose
// feed is that type and is not what the producer's sidecar claims. Each gets
// the sidecar's package feed back, or none: what the upload handler wrote but
// for its uploader's name, which nothing kept. With apply false it only
// counts. It returns the last path it read, which is after when none is left,
// and how many it found.
//
// The changed files are refiled under their facets, as ingest does for a
// location whose feed changed.
func (st *Store) RestoreUploadFeeds(ctx context.Context, prefix, after string, limit int, apply bool) (last string, found int64, err error) {
	if prefix == "" || prefix[len(prefix)-1] != '/' {
		return after, 0, fmt.Errorf("store: restore upload feeds: prefix %q must end in /", prefix)
	}
	// Every path below prefix sorts after it and before prefix with its final
	// "/" raised to "0", so the page is a range scan of the primary key.
	from, below := max(after, prefix), prefix[:len(prefix)-1]+"0"
	if err := st.pool.QueryRow(ctx, `SELECT coalesce(max(path), '') FROM (
			SELECT path FROM locations WHERE path > $1 AND path < $2 ORDER BY path LIMIT $3) p`,
		from, below, limit).Scan(&last); err != nil {
		return after, 0, fmt.Errorf("store: restore upload feeds: %w", err)
	}
	if last == "" {
		return after, 0, nil
	}
	const wrong = `FROM locations l JOIN samples s ON s.id = l.sample_id
		WHERE l.path > $1 AND l.path <= $2
		  AND l.feed = split_part(substr(l.path, length($3) + 1), '/', 1)
		  AND l.feed IS DISTINCT FROM nullif(s.provenance->'package'->>'feed', '')`
	if !apply {
		err := st.pool.QueryRow(ctx, `SELECT count(*) `+wrong, from, last, prefix).Scan(&found)
		if err != nil {
			return after, 0, fmt.Errorf("store: restore upload feeds: %w", err)
		}
		return last, found, nil
	}
	rows, err := st.pool.Query(ctx, `UPDATE locations l SET feed = k.feed FROM (
			SELECT l.path, nullif(s.provenance->'package'->>'feed', '') AS feed `+wrong+`
			ORDER BY l.path FOR NO KEY UPDATE OF l) k
		WHERE l.path = k.path
		RETURNING l.sample_id`, from, last, prefix)
	if err != nil {
		return after, 0, fmt.Errorf("store: restore upload feeds: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return after, 0, fmt.Errorf("store: restore upload feeds: %w", err)
	}
	st.refile(ctx, ids)
	return last, int64(len(ids)), nil
}
