package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// publicUploaders are the uploaders (cmd/hopper's uploaders) of the public
// upload channels: prism's form, and beamline's API for every caller that is
// not ours.
var publicUploaders = []string{"website", "api"}

// Origin is what decides who may download a file: whether only a public
// upload brought its bytes in, and what they are.
type Origin struct {
	FileType string
	Size     int64
	// Uploaded is set when every way hopper got the file, or any archive
	// holding it, was a public upload. Bytes that also came any other way (a
	// crawl, a feed, one of our own producers, or a scan fetching a package
	// from its registry) are public already, and a file held at no path
	// at all is reported uploaded: there is nothing to say it is not.
	Uploaded bool
	// Members is set when hopper unpacked files from it.
	Members bool
}

// registryFetch is a sample, s, that a scan downloaded by package URL: a
// registry's release, public wherever hopper got it. pkg:generic names a
// download URL anyone may choose, so it is not one.
const registryFetch = fetchedByScan + ` AND EXISTS (SELECT 1 FROM names n WHERE n.id = s.name_id
	AND starts_with(n.name, 'pkg:') AND NOT starts_with(n.name, 'pkg:generic/'))`

// Origin returns the file with digest sha256's [Origin], or ErrNotFound.
func (st *Store) Origin(ctx context.Context, sha256 []byte) (Origin, error) {
	var o Origin
	var elsewhere bool
	err := st.pool.QueryRow(ctx, `WITH RECURSIVE up(id, depth) AS (
			SELECT id, 0 FROM samples WHERE sha256 = $1
			UNION
			SELECT c.parent_id, up.depth + 1 FROM up JOIN contents c ON c.child_ids @> ARRAY[up.id]
			WHERE up.depth < $2
		)
		SELECT coalesce(f.file_type, ''), coalesce(f.size_bytes, 0),
			EXISTS (SELECT 1 FROM contents c WHERE c.parent_id = f.id AND cardinality(c.child_ids) > 0),
			EXISTS (SELECT 1 FROM up JOIN locations l ON l.sample_id = up.id
				WHERE NOT coalesce(l.source = 'upload' AND l.feed = ANY($3), false))
			OR EXISTS (SELECT 1 FROM up JOIN samples s ON s.id = up.id WHERE `+registryFetch+`)
		FROM samples f WHERE f.sha256 = $1`, sha256, maxMemberDepth, publicUploaders).
		Scan(&o.FileType, &o.Size, &o.Members, &elsewhere)
	if errors.Is(err, pgx.ErrNoRows) {
		return Origin{}, ErrNotFound
	}
	if err != nil {
		return Origin{}, fmt.Errorf("store: origin: %w", err)
	}
	o.Uploaded = !elsewhere
	return o, nil
}
