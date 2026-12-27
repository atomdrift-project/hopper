package store

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper/pkgparse"
	"github.com/jackc/pgx/v5"
)

// LookupArtifact describes one stored file and its own successful analysis.
type LookupArtifact struct {
	AnalyzedAt    *time.Time `json:"analyzed_at"`
	FiresAt       *int       `json:"fires_at"`
	SHA256        string     `json:"sha256"`
	PURL          string     `json:"purl,omitempty"`
	FileName      string     `json:"file_name,omitempty"`
	TraitsVersion string     `json:"traits_version,omitempty"`
	Class         string     `json:"class,omitempty"`
	State         string     `json:"state"`
	Size          int64      `json:"size"`
	Held          bool       `json:"held"`
	HasResult     bool       `json:"has_result"`
}

// ArtifactByDigest reads the artifact's metadata without reconstructing a
// verdict report or weighing the sightings ledger.
func (st *Store) ArtifactByDigest(ctx context.Context, digest []byte) (LookupArtifact, error) {
	files, err := st.lookupArtifacts(ctx, `SELECT id FROM samples WHERE sha256 = $2`, digest)
	if err == nil && len(files) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return LookupArtifact{}, err
	}
	return files[0], nil
}

// ReleaseArtifacts lists the files Hopper knows under a versioned PURL.
// A filename restricts the lookup to that registry artifact.
func (st *Store) ReleaseArtifacts(ctx context.Context, name, version, filename string) ([]LookupArtifact, error) {
	files, err := st.lookupArtifacts(ctx, `SELECT s.id FROM names n
		CROSS JOIN LATERAL (
			SELECT id FROM samples WHERE name_id = n.id AND version = $3
			UNION SELECT sample_id FROM sample_releases WHERE name_id = n.id AND version = $3
		) a
		JOIN samples s ON s.id = a.id
		WHERE n.name = $2 AND ($4 = '' OR s.provenance->'artifact'->>'filename' = $4)
			AND s.file_type IS DISTINCT FROM 'registry'`, name, version, filename)
	if err != nil {
		return nil, err
	}
	base := pkgparse.PURLWithVersion(name, version)
	for i := range files {
		if files[i].FileName == "" {
			continue
		}
		coordinate, raw, _ := strings.Cut(base, "?")
		qualifiers, err := url.ParseQuery(raw)
		if err != nil {
			return nil, fmt.Errorf("store: parse release PURL qualifiers: %w", err)
		}
		qualifiers.Set("file_name", files[i].FileName)
		qualifiers.Set("checksum", "sha256:"+files[i].SHA256)
		files[i].PURL = coordinate + "?" + strings.ReplaceAll(qualifiers.Encode(), "+", "%20")
	}
	return files, nil
}

func (st *Store) lookupArtifacts(ctx context.Context, locate string, args ...any) ([]LookupArtifact, error) {
	args = append([]any{atomscan}, args...)
	rows, err := st.pool.Query(ctx, `SELECT s.sha256, coalesce(s.size_bytes, 0),
			coalesce(s.provenance->'artifact'->>'filename', ''),
			coalesce(sc.ruleset, v.ruleset, ''), `+successfulAnalysisAt+`, v.fires_at,
			coalesce(v.class::text, ''),
			EXISTS (SELECT 1 FROM locations l WHERE l.sample_id = s.id),
			sc.sample_id IS NOT NULL AND v.digest IS NOT NULL
		FROM (`+locate+`) found
		JOIN samples s ON s.id = found.id
		LEFT JOIN scans sc ON sc.sample_id = s.id
		LEFT JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = $1
			AND v.outcome = 'ok'
		ORDER BY 3, s.sha256`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: lookup artifacts: %w", err)
	}
	var files []LookupArtifact
	var file LookupArtifact
	var digest []byte
	_, err = pgx.ForEachRow(rows, []any{
		&digest, &file.Size, &file.FileName, &file.TraitsVersion, &file.AnalyzedAt,
		&file.FiresAt, &file.Class, &file.Held, &file.HasResult,
	}, func() error {
		file.SHA256 = hex.EncodeToString(digest)
		file.State = "pending"
		if file.AnalyzedAt != nil {
			at := file.AnalyzedAt.UTC().Truncate(time.Second)
			file.AnalyzedAt = &at
			file.State = "analyzed"
		}
		files = append(files, file)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: lookup artifacts: %w", err)
	}
	return files, nil
}
