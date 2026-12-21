package store

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// The bounds on one raise, measured on the local export (PLAN.md, "Raising a
// class at lookup"). Together they hold the worst case near 7 ms and leave an
// ordinary package under 0.1 ms.
const (
	raiseRefs   = 4096 // references examined
	raiseReach  = 4096 // contained files examined
	raiseDepth  = 16   // nesting levels walked
	raiseRaised = 32   // things listed as raising the class
)

// Raiser is something a file points at or contains that is hostile.
type Raiser struct {
	// FiresAt is the raiser's own level, as in Record.
	FiresAt *int
	// Cutoff is the raiser's model recommended hostile cutoff, when known.
	Cutoff *uint16
	// Kind is dependency, command or url_fetch for a reference, member for a
	// contained file.
	Kind string
	// Name and Version are the reference as declared, or a member's release
	// name and version when it has one.
	Name    string
	Version string
	// Path is where a member sits inside the file raised: its path in each
	// archive on the way down, joined by "!!". Empty for a reference.
	Path string
	// SHA256 is the hostile file.
	SHA256 []byte
}

// Raised is what Raise found.
type Raised struct {
	By []Raiser
	// Cited are the references and contained files the ledger names that
	// atomscan does not hold hostile. Whether one raises is the ledger rule's
	// to say (hopper.Convicts); the caller weighs it, and adds those that do
	// to By.
	Cited []Cited
	// Truncated reports that a bound stopped the search: more references or
	// contained files existed than were examined, or more raisers than are
	// listed.
	Truncated bool
}

// Cited is a reference or contained file the ledger names, with its rows.
type Cited struct {
	Raiser

	Sightings []Sighting
}

// Raise finds what makes the file with id hostile beyond its own stored
// verdict: a release it declares, a URL it fetched or a file it contains that
// atomscan holds hostile. It is computed per lookup, on top of a cached
// Record, and never stored; a conviction or acquittal anywhere shows on the
// next lookup with no fan-out.
//
// A reference is resolved one hop, at the version scan pinned. Any reference
// raises when the bytes scan fetched for it are hostile, and a URL also when
// the newest file held under it is. A reference back to the file itself cannot raise it. Files are
// walked through contents to raiseDepth levels. A file
// labelled good never raises: the label is the brake on a false positive in a
// popular package, which would otherwise make every declarer hostile. Nor
// does one labelled dual-use by detection alone: a review found the tool's
// uses legitimate as well as malicious, and a file that uses it is judged by
// what its own code does. The ledger may still convict either (Cited).
//
// It is one statement, whatever the file holds: a lookup used to send one for
// each step and each level of nesting, eight for a package, and a reader
// across a network waited on the trips, not the work (2026-12-19).
func (st *Store) Raise(ctx context.Context, id int64) (*Raised, error) {
	var refs, members, citedRefs, citedMembers []byte
	var raised Raised
	err := st.pool.QueryRow(ctx, raiseSQL, id, atomscan, raiseRefs, raiseRaised+1, raiseReach, raiseDepth, ledgerRows).
		Scan(&raised.Truncated, &refs, &members, &citedRefs, &citedMembers)
	if err != nil {
		return nil, fmt.Errorf("store: raise %d: %w", id, err)
	}
	for _, part := range [][]byte{refs, members} {
		by, err := jsonRows[raiserRow](part)
		if err != nil {
			return nil, fmt.Errorf("store: raise %d: %w", id, err)
		}
		for i := range by {
			raised.By = append(raised.By, by[i].raiser())
		}
	}
	held := map[string]bool{}
	for _, r := range raised.By {
		held[citedKey(r)] = true
	}
	index := map[string]int{}
	for _, part := range [][]byte{citedRefs, citedMembers} {
		rows, err := jsonRows[citedRow](part)
		if err != nil {
			return nil, fmt.Errorf("store: raise %d: cited: %w", id, err)
		}
		for i := range rows {
			r := rows[i].raiser()
			k := citedKey(r)
			if held[k] {
				continue // atomscan holds it hostile: it raises as it is
			}
			at, ok := index[k]
			if !ok {
				at = len(raised.Cited)
				index[k] = at
				raised.Cited = append(raised.Cited, Cited{Raiser: r})
			}
			g := rows[i].Sighting
			g.clean()
			raised.Cited[at].Sightings = append(raised.Cited[at].Sightings, g)
		}
	}
	if len(raised.By) > raiseRaised {
		raised.By, raised.Truncated = raised.By[:raiseRaised], true
	}
	return &raised, nil
}

// raiserRow is a [Raiser] as raiseSQL spells it.
type raiserRow struct {
	FiresAt *int
	Cutoff  *uint16
	Kind    string
	Name    string
	Version string
	Path    string
	Digest  string // hex
}

func (r *raiserRow) raiser() Raiser {
	var digest []byte // nil for a reference whose bytes nothing fetched
	if r.Digest != "" {
		digest, _ = hex.DecodeString(r.Digest) //nolint:errcheck // encode(…, 'hex') wrote it
	}
	return Raiser{FiresAt: r.FiresAt, Cutoff: r.Cutoff, Kind: r.Kind, Name: r.Name, Version: r.Version, Path: r.Path, SHA256: digest}
}

// citedRow is a sighting and the raiser it names.
type citedRow struct {
	raiserRow
	Sighting
}

// jsonRows reads rows a statement returned as one json_agg; none is null.
func jsonRows[T any](raw []byte) ([]T, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var rows []T
	err := json.Unmarshal(raw, &rows)
	return rows, err
}

// raiseHostile is the conviction gate for detections, not for ledger claims.
var raiseHostile = hostileSQL("v")

// raiseLabel is the review gate for detections, on a samples row aliased s:
// a file labelled good or dual-use does not raise by what atomscan found.
const raiseLabel = `s.label NOT IN ('good', 'dual-use')`

// hostileSQL says whether the atomscan verdict row alias is hostile.
func hostileSQL(alias string) string {
	return `(CASE WHEN ` + alias + `.summary ? 'cutoff'
  THEN ` + defaultClassSQL(alias, "") + ` ELSE ` + alias + `.class END) = 'hostile'`
}

// verdictCutoffSQL extracts the recorded hostile cutoff from a verdicts row
// aliased v, preferring "cutoff" over the earlier "default_fpr" spelling.
const verdictCutoffSQL = `coalesce(
	CASE WHEN jsonb_typeof(v.summary->'cutoff') = 'number' THEN (v.summary->>'cutoff')::int END,
	CASE WHEN jsonb_typeof(v.summary->'default_fpr') = 'number' THEN (v.summary->>'default_fpr')::int END
)`

// hostileTargets selects the hostile files that the reference r resolves to,
// by the rule on [Store.Raise]. scanner is atomscan's id, as the query spells it.
func hostileTargets(scanner string) string {
	verdict := ` JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = ` + scanner + ` AND ` + raiseHostile
	return `SELECT s.id, s.sha256, v.fires_at, ` + verdictCutoffSQL + ` AS cutoff
					FROM samples s` + verdict + `
					WHERE r.kind <> 'url_fetch' AND s.name_id = r.name_id AND s.version = r.version AND ` + raiseLabel + `
					UNION ALL
					SELECT s.id, s.sha256, v.fires_at, ` + verdictCutoffSQL + ` AS cutoff
					FROM (SELECT id, sha256, label FROM samples
					      WHERE r.kind = 'url_fetch' AND name_id = r.name_id AND version = r.version
					      ORDER BY id DESC LIMIT 1) s` + verdict + `
					WHERE ` + raiseLabel + `
					UNION ALL
					SELECT s.id, s.sha256, v.fires_at, ` + verdictCutoffSQL + ` AS cutoff
					FROM samples s` + verdict + `
					WHERE s.sha256 = r.fetched AND ` + raiseLabel
}

// raiseSQL finds what raises the file $1: whether a bound cut the search
// short, the references and members atomscan holds hostile, and those the
// ledger names, each kind as one JSON array. $2 is atomscan; the rest are the
// bounds above, as Raise passes them.
//
// walk is what the file contains, breadth first. Each step is a LATERAL read
// fenced by OFFSET 0: planned as a join, the recursion is estimated at
// thousands of rows and hashes the whole of contents. UNION drops a file met
// twice at one depth; content addressing makes a cycle a file that contains
// itself, which the root's is kept out of, and any deeper one ends at the
// depth bound. The walk is cut at a few times the files examined, since a
// file can sit at several depths, and the shallowest files are the ones
// examined, oldest first. reach is then read as an array, which the
// planner takes for a few ids, as it is, and probes by key.
var raiseSQL = `WITH RECURSIVE walk (id, depth) AS (
		SELECT u, 1 FROM contents c, unnest(c.child_ids) u WHERE c.parent_id = $1 AND u <> $1
		UNION
		SELECT k.id, t.depth + 1 FROM walk t CROSS JOIN LATERAL (
			SELECT u AS id FROM contents c, unnest(c.child_ids) u WHERE c.parent_id = t.id AND u <> $1 OFFSET 0) k
		WHERE t.depth <= $6
	), walked AS MATERIALIZED (SELECT id, depth FROM walk LIMIT 4 * $5::int
	), files AS MATERIALIZED (SELECT id, min(depth) AS depth FROM walked WHERE depth <= $6
		GROUP BY id ORDER BY min(depth), id LIMIT $5 + 1
	), reach AS MATERIALIZED (SELECT id FROM files ORDER BY depth, id LIMIT $5)
	SELECT (SELECT count(*) > $3 FROM (SELECT 1 FROM refs WHERE sample_id = $1 LIMIT $3 + 1) r)
			OR (SELECT count(*) > $5 FROM files)
			OR (SELECT count(*) >= 4 * $5::int OR coalesce(bool_or(depth > $6), false) FROM walked),
		(SELECT json_agg(x) FROM (` + raisingRefs + `) x),
		(SELECT json_agg(x) FROM (` + raisingMembers + `) x),
		(SELECT json_agg(x) FROM (` + citedRefs + `) x),
		(SELECT json_agg(x) FROM (` + citedMembers + `) x)`

// raisingRefs are the references of the file that resolve to something
// hostile. It is driven from the file's own references so the cost is one
// probe per reference, whatever the size of the tables. As a plain join the
// planner may scan every release instead.
var raisingRefs = `SELECT hit.kind::text AS "Kind", n.name AS "Name", hit.version AS "Version",
			encode(hit.sha256, 'hex') AS "Digest", hit.fires_at AS "FiresAt", hit.cutoff AS "Cutoff" FROM (
		SELECT r.kind, r.name_id, r.version, h.sha256, h.fires_at, h.cutoff
		FROM (SELECT name_id, version, kind, fetched FROM refs WHERE sample_id = $1
		      ORDER BY name_id, version, kind LIMIT $3) r
		CROSS JOIN LATERAL (
			SELECT x.sha256, x.fires_at, x.cutoff FROM (
				` + hostileTargets("$2") + `
			) x WHERE x.id <> $1 LIMIT 1) h
		ORDER BY r.name_id, r.version, r.kind
		LIMIT $4) hit
	JOIN names n ON n.id = hit.name_id
	ORDER BY n.name, hit.version, hit.kind`

// raisingMembers are the contained files atomscan holds hostile, each with
// where it sits inside the root: its path in each archive on the way down,
// joined by "!!". The path climbs from the member, so only the path arrays of
// the archives holding it are read, never those of everything walked on the
// way down. A member reached through several archives gets one of its paths.
var raisingMembers = `SELECT 'member' AS "Kind", coalesce(n.name, '') AS "Name", h.version AS "Version",
		encode(h.sha256, 'hex') AS "Digest", h.fires_at AS "FiresAt", h.cutoff AS "Cutoff", coalesce((
		WITH RECURSIVE up (file, path, depth) AS (
			SELECT h.id, NULL::text, 0
			UNION ALL
			SELECT k.parent_id, k.path || coalesce('!!' || up.path, ''), up.depth + 1
			FROM up CROSS JOIN LATERAL (
				SELECT c.parent_id, u.path FROM contents c, unnest(c.child_ids, c.paths) AS u (child, path)
				WHERE c.child_ids @> ARRAY[up.file] AND u.child = up.file
					AND c.parent_id = ANY (ARRAY(SELECT id FROM reach UNION ALL SELECT $1::bigint))
				ORDER BY c.parent_id LIMIT 1) k
			WHERE up.file <> $1 AND up.depth <= $6)
		SELECT path FROM up WHERE file = $1 LIMIT 1), '') AS "Path"
	FROM (SELECT s.id, s.name_id, s.version, s.sha256, v.fires_at, ` + verdictCutoffSQL + ` AS cutoff
		FROM verdicts v JOIN samples s ON s.id = v.sample_id
		WHERE v.scanner_id = $2 AND ` + raiseHostile + ` AND v.sample_id = ANY (ARRAY(SELECT id FROM reach)) AND ` + raiseLabel + `
		ORDER BY s.sha256
		LIMIT $4) h
	LEFT JOIN names n ON n.id = h.name_id
	ORDER BY h.sha256`

// RaiseBy applies what Raise found to a record: anything hostile it points at
// or contains makes it hostile, at the tightest level among its own and
// theirs. Only hostile raises, so a record is never lowered. A raised record
// whose own level said it never fires (-1), with no measured level among
// what raised it, has no level: it is hostile, so "never fires" would lie.
func (r *Record) RaiseBy(raised *Raised) {
	if raised == nil || len(raised.By) == 0 {
		return
	}
	r.Class = "hostile"
	var level *int
	if r.FiresAt != nil && *r.FiresAt >= 0 {
		level = r.FiresAt
	}
	for _, by := range raised.By {
		if by.FiresAt != nil && *by.FiresAt >= 0 && (level == nil || *by.FiresAt < *level) {
			l := *by.FiresAt
			level = &l
		}
	}
	r.FiresAt = level
}

// citedRefs are the references of the file the ledger names, a row a
// sighting. One a review cleared is left out, as a file labelled good is. One
// labelled dual-use is kept: the review weighed what the tool does, not a
// report that it was compromised.
//
// A reference back to the file itself cannot raise it, so self-references
// are settled inside the LIMITed subquery, against the file's own row. The
// LIMIT keeps the planner from flattening it: with the subject joined at the
// outer level instead, the generic plan pgx's prepared statements settle on
// walked names_name_key end to end for the ORDER BY — 4.2M names, 7s a lookup
// against a 5s budget — and /v1/lookup failed 4–10% of the time from
// 2026-11-23.
//
// A URL fetch is cleared when the bytes it served are labelled good by review
// (Reviewed), a release when every file of it held is — the ledger convicts a
// release, not a file, so one cleared wheel does not acquit the sdist beside
// it. That is one probe of samples per reference, so it is asked only of the
// few the ledger names: OFFSET 0 keeps the join from being flattened into the
// filter, which the planner otherwise pushes down onto every reference (14 ms
// against 21 ms for 2,979 references on 2026-11-30).
var citedRefs = sightingColumns + `, g.ref_kind::text AS "Kind", g.ref_name AS "Name", g.ref_version AS "Version",
		encode(g.ref_fetched, 'hex') AS "Digest"
	FROM (SELECT g.first_seen, g.published_at, g.source, g.relayer, g.operator, g.subject, g.affected,
	             g.url, g.note, g.filename, g.handle, g.claim, g.basis, r.kind AS ref_kind, r.name_id AS ref_name_id, n.name AS ref_name,
	             r.version AS ref_version, r.fetched AS ref_fetched
	      FROM (SELECT f.name_id, f.version, f.kind, f.fetched,
	                   (f.name_id, f.version) IS NOT DISTINCT FROM (s.name_id, s.version) AS own
	            FROM refs f JOIN samples s ON s.id = f.sample_id
	            WHERE f.sample_id = $1 AND f.fetched IS DISTINCT FROM s.sha256
	            ORDER BY f.name_id, f.version, f.kind LIMIT $3) r
	      JOIN names n ON n.id = r.name_id
	      JOIN sightings g ON (g.subject = n.name AND NOT r.own) OR g.subject = encode(r.fetched, 'hex')
	      OFFSET 0) g
	WHERE (CASE WHEN g.ref_kind = 'url_fetch'
	            THEN (SELECT bool_and(` + reviewedGood + `) FROM samples c WHERE c.sha256 = g.ref_fetched)
	            ELSE (SELECT bool_and(` + reviewedGood + `) FROM samples c
	                  WHERE c.name_id = g.ref_name_id AND c.version = g.ref_version
	                    AND c.file_type IS DISTINCT FROM 'registry')
	       END) IS NOT TRUE
	ORDER BY g.ref_name, g.ref_version, g.ref_kind
	LIMIT $7`

// citedMembers are the contained files the ledger names, but for those
// labelled good, a row a sighting.
const citedMembers = sightingColumns + `, 'member' AS "Kind", coalesce(n.name, '') AS "Name", s.version AS "Version",
		encode(s.sha256, 'hex') AS "Digest"
	FROM samples s
	LEFT JOIN names n ON n.id = s.name_id
	JOIN sightings g ON g.subject = encode(s.sha256, 'hex') OR g.subject = n.name
	WHERE s.id = ANY (ARRAY(SELECT id FROM reach)) AND s.label <> 'good'
	ORDER BY s.sha256
	LIMIT $7`

// citedKey names a raiser: a file by its digest, a reference by what it
// declares.
func citedKey(r Raiser) string {
	if r.Kind == "member" || r.Kind == "url_fetch" && len(r.SHA256) > 0 {
		return string(r.SHA256)
	}
	return r.Kind + "\x00" + r.Name + "\x00" + r.Version
}
