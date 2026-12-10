package store

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// A label set on an archive says something about the files inside it, to any
// depth. A good archive vouches for all of them but those whose own scan says
// hostile, and what is inside those. A bad one implicates only a few (qualifies): a file its own scan
// rates hostile, or one the archive's report cites for a suspicious or hostile
// finding that looks like the attacker's own work. A finding about an archive
// often draws on the clean tools it carries, and those say who they are, so a
// cited file that claims a product name or signer does not qualify unless
// rated hostile. A file with a platform vendor's verified signature never
// does. Of those that qualify, the top cascadeBadLimit are those the
// archive's findings rest on most, then the worse rated.
//
// An inherited label is a guess about an unjudged file, so only unknown and
// sighted files take one, and it names the archive it came from
// (cascadePrefix) so that a change to the archive's label takes it back.
// References (refs) are not contents: nothing is inherited across them.
const (
	cascadePrefix   = "cascade:"
	cascadeBadLimit = 3
	suspiciousCrit  = 4 // a finding's criticality
	hostileCrit     = 5
	hostileWeight   = 10 // what a hostile finding counts for against a suspicious one
)

// holdings is the SQL for the ids of everything inside the sample $1.
const holdings = `WITH RECURSIVE held(id) AS (
		SELECT u.id FROM contents c, unnest(c.child_ids) AS u(id) WHERE c.parent_id = $1
		UNION
		SELECT u.id FROM held h JOIN contents c ON c.parent_id = h.id, unnest(c.child_ids) AS u(id)
	) `

// taintedSQL is the ids of the files inside the sample $1 that no good label
// may reach: those the scanner $2 rates hostile, and everything inside them,
// whether that is listed under the file itself or, by its path, beside it.
var taintedSQL = holdings + `, hostile(id) AS (
		SELECT h.id FROM held h JOIN verdicts v ON v.sample_id = h.id AND v.scanner_id = $2
		WHERE ` + defaultClassSQL("v", "") + ` = 'hostile'
	), listed(id) AS (
		SELECT i.id FROM (SELECT $1::bigint AS id UNION SELECT id FROM held) p
		JOIN contents c ON c.parent_id = p.id
		CROSS JOIN LATERAL (SELECT u.path FROM unnest(c.child_ids, c.paths) AS u(id, path)
			WHERE u.id IN (SELECT id FROM hostile)) o
		CROSS JOIN LATERAL (SELECT u.id FROM unnest(c.child_ids, c.paths) AS u(id, path)
			WHERE starts_with(u.path, o.path || '!!')) i
	), tainted(id) AS (
		SELECT id FROM hostile UNION SELECT id FROM listed
		UNION
		SELECT u.id FROM tainted t JOIN contents c ON c.parent_id = t.id, unnest(c.child_ids) AS u(id)
	)
	SELECT coalesce(array_agg(id), '{}') FROM tainted`

// inherit is a file whose label the cascade changes.
type inherit struct {
	From, FromSource, To string
	SHA256               []byte
	ID                   int64
}

// Cascaded counts the files a cascade relabels, by the label they end with.
type Cascaded struct {
	Good, Bad, Unknown int
}

// Total is the number of files relabelled.
func (c Cascaded) Total() int { return c.Good + c.Bad + c.Unknown }

// Cascade brings the labels inside the archive id into line with the
// archive's own, and reports what changes. With dryRun nothing is written. A
// file that is not an archive changes nothing.
func (st *Store) Cascade(ctx context.Context, id int64, dryRun bool) (Cascaded, error) {
	var (
		changes []inherit
		got     Cascaded
	)
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		var (
			sha           []byte
			label, source string
		)
		err := tx.QueryRow(ctx, `SELECT s.sha256, s.label::text, coalesce(s.label_source, '') FROM samples s
			WHERE s.id = $1 AND EXISTS (SELECT 1 FROM contents c WHERE c.parent_id = s.id)`, id).Scan(&sha, &label, &source)
		// A conflict is a label still being argued over. An archive that
		// inherited its label is covered by the one it came from.
		if errors.Is(err, pgx.ErrNoRows) || source == "conflict" || strings.HasPrefix(source, cascadePrefix) {
			return nil
		}
		if err != nil {
			return err
		}
		mark := cascadePrefix + hex.EncodeToString(sha)
		// The files that may take the label.
		var implicated, tainted []int64
		switch label {
		case "good":
			err = tx.QueryRow(ctx, taintedSQL, id, atomscan).Scan(&tainted)
		case "bad":
			implicated, err = st.implicated(ctx, tx, id)
		default: // any other label only takes back what was inherited
		}
		if err != nil {
			return err
		}
		// Rows are taken in digest order, as every writer of samples takes them.
		// A dry run writes nothing, so it locks nothing.
		lock := " FOR NO KEY UPDATE OF s"
		if dryRun {
			lock = ""
		}
		rows, err := tx.Query(ctx, holdings+`SELECT s.id, s.sha256, s.label::text AS "from",
			coalesce(s.label_source, '') AS fromsource, w.to_label AS "to"
			FROM held JOIN samples s ON s.id = held.id
			CROSS JOIN LATERAL (SELECT CASE
				WHEN $2 = 'good' AND NOT s.id = ANY($5) THEN $2
				WHEN $2 = 'bad' AND s.id = ANY($4) THEN $2
				ELSE 'unknown' END AS to_label) w
			WHERE s.id <> $1 AND (s.label_source = $3 OR (w.to_label <> 'unknown' AND s.label IN ('unknown', 'sighted')))
			  AND (s.label::text <> w.to_label)
			ORDER BY s.sha256`+lock, id, label, mark, implicated, tainted)
		if err != nil {
			return err
		}
		if changes, err = pgx.CollectRows(rows, pgx.RowToStructByName[inherit]); err != nil {
			return err
		}
		if dryRun {
			return nil
		}
		return applyCascade(ctx, tx, mark, changes)
	})
	if err != nil {
		return got, fmt.Errorf("store: cascade %d: %w", id, err)
	}
	for _, c := range changes {
		switch c.To {
		case "good":
			got.Good++
		case "bad":
			got.Bad++
			// Few enough to name each, so a wrong one can be traced.
			slog.InfoContext(ctx, "store: cascade: file implicated by its archive", "sample_id", id,
				"sha256", hex.EncodeToString(c.SHA256), "dry_run", dryRun)
		default:
			got.Unknown++
		}
	}
	if !dryRun && len(changes) > 0 {
		ids := make([]int64, len(changes))
		for i := range changes {
			ids[i] = changes[i].ID
		}
		st.refile(ctx, ids)
		slog.InfoContext(ctx, "store: archive label passed to its contents", "sample_id", id, "files", len(changes))
	}
	return got, nil
}

// applyCascade writes changes, each with its label event. A file given back to
// unknown loses its source.
func applyCascade(ctx context.Context, tx pgx.Tx, mark string, changes []inherit) error {
	ids, shas, from, to := make([]int64, len(changes)), make([][]byte, len(changes)), make([]string, len(changes)), make([]string, len(changes))
	for i, c := range changes {
		ids[i], shas[i], from[i], to[i] = c.ID, c.SHA256, c.From, c.To
	}
	_, err := tx.Exec(ctx, `WITH u AS (
			SELECT id, sha256, from_label, to_label FROM unnest($1::bigint[], $2::bytea[],
				$3::text[], $4::text[]) AS u(id, sha256, from_label, to_label)
		), relabel AS (
			UPDATE samples s SET label = u.to_label::label,
				label_source = CASE WHEN u.to_label <> 'unknown' THEN $5 END
			FROM u WHERE s.id = u.id
		), flag AS (
			UPDATE scans sc SET flagged = true FROM u WHERE sc.sample_id = u.id AND u.to_label = 'bad' AND NOT sc.flagged
		)
		INSERT INTO label_events (sha256, from_label, to_label, reason)
		SELECT encode(sha256, 'hex'), from_label, to_label, 'cascade' FROM u`, ids, shas, from, to, mark)
	return err
}

// support is how much an archive's findings rest on one file.
type support struct {
	share float64 // of the findings citing it, each split among its sources
	sole  bool    // the only source of one of them
}

// supports weighs the files that an archive's findings cite, by digest.
func supports(findings []cascadeFinding) map[string]support {
	m := map[string]support{}
	for _, f := range findings {
		if f.Crit < suspiciousCrit {
			continue
		}
		// An empty digest is the reported file itself: a source all the same.
		sources := map[string]bool{}
		for _, from := range f.From {
			sources[from.SHA256] = true
		}
		weight := 1.0
		if f.Crit >= hostileCrit {
			weight = hostileWeight
		}
		for sha := range sources {
			s := m[sha]
			s.share += weight / float64(len(sources))
			s.sole = s.sole || len(sources) == 1
			m[sha] = s
		}
	}
	delete(m, "")
	return m
}

// candidate is a file inside a bad archive that may share its label.
type candidate struct {
	sha     string
	report  []byte // compressed
	rests   support
	id      int64
	rank    int // of its class: hostile, suspicious, other
	firesAt int
	named   bool // claims a product name or a signer
	hidden  bool // a payload cut or decoded out of its carrier, not a file shipped in it
}

// qualifies reports whether the bad archive's label may be laid on c.
func (st *Store) qualifies(ctx context.Context, c *candidate) bool {
	const rankHostile, rankSuspicious = 0, 1
	// An advisory about a package's name says nothing of a file's content.
	var worst, listed int
	for _, f := range st.findings(ctx, c.id, c.report) {
		if f.Crit < suspiciousCrit {
			continue
		}
		if strings.Contains(f.ID, "/listed-name::") {
			listed++
			continue
		}
		worst = max(worst, f.Crit)
	}
	cited := c.rests.share > 0
	switch {
	case c.rank == rankHostile:
		return worst > 0 || listed == 0
	case !cited || c.named:
		return false
	case c.rank == rankSuspicious || c.hidden:
		return true
	default:
		return worst >= hostileCrit || (worst >= suspiciousCrit && c.rests.sole)
	}
}

// implicated returns the files inside the bad archive id that its malice is
// laid on: up to cascadeBadLimit, most responsible first.
func (st *Store) implicated(ctx context.Context, tx pgx.Tx, id int64) ([]int64, error) {
	var packed []byte
	err := tx.QueryRow(ctx, `SELECT detail FROM verdicts WHERE sample_id = $1 AND scanner_id = $2`, id, atomscan).Scan(&packed)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	rests := supports(st.findings(ctx, id, packed))
	var cited [][]byte
	for digest := range rests {
		if sha, err := hex.DecodeString(digest); err == nil && len(sha) == 32 {
			cited = append(cited, sha)
		}
	}
	// A path segment starting "##" or "embedded:" is a layer the scanner
	// recovered from inside a file, not a file the archive lists.
	class := defaultClassSQL("v", "")
	rows, err := tx.Query(ctx, `WITH RECURSIVE held(id, path) AS (
			SELECT u.id, u.path FROM contents c, unnest(c.child_ids, c.paths) AS u(id, path) WHERE c.parent_id = $1
			UNION
			SELECT u.id, u.path FROM held h JOIN contents c ON c.parent_id = h.id, unnest(c.child_ids, c.paths) AS u(id, path)
		), found AS (
			SELECT id, bool_or(path ~ '(^|!!)(##|embedded:)[^!]*$') AS hidden FROM held WHERE id <> $1 GROUP BY id
		)
		SELECT s.id, s.sha256, f.hidden,
			CASE `+class+` WHEN 'hostile' THEN 0 WHEN 'suspicious' THEN 1 ELSE 2 END, nullif(v.fires_at, -1), v.detail,
			EXISTS (SELECT 1 FROM claims k WHERE k.sample_id = s.id AND (k.name <> '' OR k.signer <> ''))
		FROM found f JOIN samples s ON s.id = f.id
		LEFT JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = $2
		WHERE (`+class+` = 'hostile' OR s.sha256 = ANY($3))
		  AND NOT EXISTS (SELECT 1 FROM claims k WHERE k.sample_id = s.id AND k.ident->>'trust' = 'platform')`, id, atomscan, cited)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var found []candidate
	for rows.Next() {
		var (
			c       candidate
			sha     []byte
			firesAt *int
		)
		if err := rows.Scan(&c.id, &sha, &c.hidden, &c.rank, &firesAt, &c.report, &c.named); err != nil {
			return nil, err
		}
		c.sha, c.firesAt = hex.EncodeToString(sha), math.MaxInt
		if firesAt != nil {
			c.firesAt = *firesAt
		}
		c.rests = rests[c.sha]
		if st.qualifies(ctx, &c) {
			found = append(found, c)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(found, func(a, b candidate) int {
		return cmp.Or(cmp.Compare(b.rests.share, a.rests.share), cmp.Compare(a.rank, b.rank),
			cmp.Compare(a.firesAt, b.firesAt), cmp.Compare(a.sha, b.sha))
	})
	ids := make([]int64, 0, cascadeBadLimit)
	for _, c := range found[:min(len(found), cascadeBadLimit)] {
		ids = append(ids, c.id)
	}
	return ids, nil
}

// cascadeFinding is what the cascade reads of a report's finding.
type cascadeFinding struct {
	ID   string `json:"id"`
	From []struct {
		SHA256 string `json:"sha256"`
	} `json:"from"`
	Crit int `json:"crit"`
}

// findings returns the findings of a compressed report, none when there is no
// report. One that cannot be read is logged and counts as none: what scans
// say of the files themselves still stands.
func (st *Store) findings(ctx context.Context, id int64, packed []byte) []cascadeFinding {
	if len(packed) == 0 {
		return nil
	}
	var report struct {
		Traits []cascadeFinding `json:"traits"`
	}
	raw, err := st.dec.DecodeAll(packed, nil)
	if err == nil {
		err = json.Unmarshal(raw, &report)
	}
	if err != nil {
		slog.WarnContext(ctx, "store: cascade: report unreadable", "sample_id", id, "error", err)
		return nil
	}
	return report.Traits
}

// cascade is Cascade for archives whose label or contents a commit has just
// changed. The commit stands whatever happens here, so a failure is logged;
// CascadeAll repairs it.
func (st *Store) cascade(ctx context.Context, ids ...int64) {
	for _, id := range ids {
		if _, err := st.Cascade(ctx, id, false); err != nil {
			slog.WarnContext(ctx, "store: label not passed to archive contents", "sample_id", id, "error", err)
		}
	}
}

// CascadeAll runs Cascade over the archives labelled good or bad that were
// scanned or relabelled at or after since, for contents recorded without their
// archive's label. Good archives go first, so a file one vouches for and
// another implicates is settled the same way on every run. It reports the
// archives visited and the files changed; with dryRun, which would change,
// counting a file under each archive that would change it.
func (st *Store) CascadeAll(ctx context.Context, since time.Time, dryRun bool) (archives int, got Cascaded, err error) {
	// A nested archive has no scan of its own; the walk from the one that
	// was scanned reaches its contents.
	rows, err := st.pool.Query(ctx, `WITH touched AS (
			SELECT sample_id AS id FROM scans WHERE scanned_at >= $1
			UNION
			SELECT s.id FROM label_events e JOIN samples s ON s.sha256 =
				CASE WHEN e.sha256 ~ '^[0-9a-f]{64}$' THEN decode(e.sha256, 'hex') END
			WHERE e.observed_at >= $1 AND e.reason <> 'cascade'
		)
		SELECT s.id FROM touched t JOIN samples s ON s.id = t.id
		WHERE s.label IN ('good', 'bad') AND EXISTS (SELECT 1 FROM contents c WHERE c.parent_id = s.id)
		ORDER BY s.label = 'bad', s.id`, since)
	if err != nil {
		return 0, got, fmt.Errorf("store: cascade all: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, got, fmt.Errorf("store: cascade all: %w", err)
	}
	slog.InfoContext(ctx, "store: cascade starting", "since", since, "archives", len(ids), "dry_run", dryRun)
	for _, id := range ids {
		n, err := st.Cascade(ctx, id, dryRun)
		if err != nil {
			return archives, got, err
		}
		archives++
		got.Good, got.Bad, got.Unknown = got.Good+n.Good, got.Bad+n.Bad, got.Unknown+n.Unknown
		if archives%1000 == 0 {
			slog.InfoContext(ctx, "store: cascade progress", "archives", archives, "of", len(ids),
				"good", got.Good, "bad", got.Bad, "unknown", got.Unknown, "dry_run", dryRun)
		}
	}
	return archives, got, nil
}
