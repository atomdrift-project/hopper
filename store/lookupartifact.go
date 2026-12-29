package store

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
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

// PredecessorArtifact finds the artifact from the latest prior version of name
// stored in Hopper strictly before currentVersion. When filename is supplied
// and embeds currentVersion, it matches the counterpart artifact whose
// filename substitutes the predecessor version; otherwise it requires a single
// unambiguous artifact for that prior version.
func (st *Store) PredecessorArtifact(ctx context.Context, name, currentVersion, filename string) (LookupArtifact, error) {
	if name == "" || currentVersion == "" {
		return LookupArtifact{}, ErrNotFound
	}
	rows, err := st.pool.Query(ctx, `SELECT DISTINCT v.version
		FROM names n
		CROSS JOIN LATERAL (
			SELECT version FROM samples WHERE name_id = n.id AND version <> '' AND file_type IS DISTINCT FROM 'registry'
			UNION
			SELECT sr.version FROM sample_releases sr
			JOIN samples s ON s.id = sr.sample_id
			WHERE sr.name_id = n.id AND sr.version <> '' AND s.file_type IS DISTINCT FROM 'registry'
		) v
		WHERE n.name = $1 AND v.version <> $2`, name, currentVersion)
	if err != nil {
		return LookupArtifact{}, fmt.Errorf("store: list release versions: %w", err)
	}
	var prior []string
	var ver string
	if _, err := pgx.ForEachRow(rows, []any{&ver}, func() error {
		if compareReleaseVersions(ver, currentVersion) < 0 {
			prior = append(prior, ver)
		}
		return nil
	}); err != nil {
		return LookupArtifact{}, fmt.Errorf("store: scan release versions: %w", err)
	}
	if len(prior) == 0 {
		return LookupArtifact{}, ErrNotFound
	}
	// Walk candidates newest-first so a prior release that lacks a matching
	// counterpart (e.g. a different platform wheel) falls back to the next
	// earlier release that has one.
	for i := 1; i < len(prior); i++ {
		for j := i; j > 0 && compareReleaseVersions(prior[j-1], prior[j]) < 0; j-- {
			prior[j-1], prior[j] = prior[j], prior[j-1]
		}
	}
	prefix, suffix, hasShape := splitVersionShape(filename, currentVersion)
	for _, candidateVersion := range prior {
		wantFile := ""
		if hasShape {
			wantFile = prefix + candidateVersion + suffix
		}
		files, err := st.ReleaseArtifacts(ctx, name, candidateVersion, wantFile)
		if err != nil {
			return LookupArtifact{}, err
		}
		if len(files) == 1 {
			if files[0].PURL == "" {
				files[0].PURL = pkgparse.PURLWithVersion(name, candidateVersion)
			}
			return files[0], nil
		}
	}
	return LookupArtifact{}, ErrNotFound
}

func splitVersionShape(filename, version string) (prefix, suffix string, ok bool) {
	if filename == "" || version == "" {
		return "", "", false
	}
	idx := strings.LastIndex(filename, version)
	if idx < 0 {
		return "", "", false
	}
	return filename[:idx], filename[idx+len(version):], true
}

// compareReleaseVersions orders common package versions (semver, Go v-prefixed,
// PEP 440 / NuGet dotted numeric, and pre-release tags). Release versions sort
// above pre-releases of the same numeric core (1.2.0-rc1 < 1.2.0).
func compareReleaseVersions(a, b string) int {
	if a == b {
		return 0
	}
	aCore, aPre := splitVersionParts(a)
	bCore, bPre := splitVersionParts(b)
	n := max(len(aCore), len(bCore))
	for i := range n {
		av := versionSeg{numeric: true}
		if i < len(aCore) {
			av = aCore[i]
		}
		bv := versionSeg{numeric: true}
		if i < len(bCore) {
			bv = bCore[i]
		}
		if c := compareVersionSeg(av, bv); c != 0 {
			return c
		}
	}
	switch {
	case aPre == "" && bPre == "":
		return strings.Compare(a, b)
	case aPre == "":
		return 1
	case bPre == "":
		return -1
	default:
		return comparePreRelease(aPre, bPre)
	}
}

type versionSeg struct {
	text    string
	num     uint64
	numeric bool
}

func splitVersionParts(v string) (core []versionSeg, pre string) {
	v = strings.TrimSpace(v)
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	if plus := strings.IndexByte(v, '+'); plus >= 0 {
		v = v[:plus]
	}
	if dash := strings.IndexByte(v, '-'); dash >= 0 {
		pre = v[dash+1:]
		v = v[:dash]
	}
	for part := range strings.SplitSeq(v, ".") {
		if n, err := strconv.ParseUint(part, 10, 64); err == nil {
			core = append(core, versionSeg{num: n, numeric: true})
		} else {
			// Split leading numeric run if present (e.g. PEP 440 "1rc1", "0a2").
			i := 0
			for i < len(part) && part[i] >= '0' && part[i] <= '9' {
				i++
			}
			if i > 0 {
				if n, err := strconv.ParseUint(part[:i], 10, 64); err == nil {
					core = append(core, versionSeg{num: n, numeric: true})
					if pre == "" {
						pre = part[i:]
					} else {
						pre = part[i:] + "." + pre
					}
					continue
				}
			}
			core = append(core, versionSeg{text: part})
		}
	}
	return core, pre
}

func compareVersionSeg(a, b versionSeg) int {
	switch {
	case a.numeric && b.numeric:
		if a.num < b.num {
			return -1
		}
		if a.num > b.num {
			return 1
		}
		return 0
	case a.numeric:
		return 1
	case b.numeric:
		return -1
	default:
		return strings.Compare(a.text, b.text)
	}
}

func comparePreRelease(a, b string) int {
	as := strings.FieldsFunc(a, func(r rune) bool { return r == '.' || r == '-' })
	bs := strings.FieldsFunc(b, func(r rune) bool { return r == '.' || r == '-' })
	for i := 0; i < len(as) && i < len(bs); i++ {
		an, aErr := strconv.ParseUint(as[i], 10, 64)
		bn, bErr := strconv.ParseUint(bs[i], 10, 64)
		switch {
		case aErr == nil && bErr == nil:
			if an < bn {
				return -1
			}
			if an > bn {
				return 1
			}
		case aErr == nil:
			return -1
		case bErr == nil:
			return 1
		default:
			if c := strings.Compare(as[i], bs[i]); c != 0 {
				return c
			}
		}
	}
	if len(as) < len(bs) {
		return -1
	}
	if len(as) > len(bs) {
		return 1
	}
	return 0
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
