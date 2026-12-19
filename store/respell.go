package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/atomdrift-project/hopper/pkgparse"
	"github.com/jackc/pgx/v5"
)

// Names and sighting subjects are joined by plain equality, so both must be
// spelled as NameOf spells them today. When the canonical form changes -- as
// it did on 2026-12-12, when pkg:github began folding case -- rows stored under
// the old spelling stop meeting the new ones: a claim on pkg:github/Owner/Repo
// cites nothing filed under pkg:github/owner/repo, and one package's files are
// split between two names. Respell moves them onto today's spelling.

// NameRespelling is one names row NameOf now spells differently.
type NameRespelling struct {
	From, To string
	ID       int64
	// Into is the row this one folds into: the one already spelled To, or
	// another row here that takes the spelling first. Zero renames this row.
	Into int64
}

// SightingRespelling is one ledger row whose subject NameOf now spells
// differently, or whose releases hold a PURL's escapes.
type SightingRespelling struct {
	Key SightingKey // as stored
	To  string
	// Affected is the releases it covers without a PURL's escapes
	// ("v4.4.0+incompatible"), as samples stores a version.
	Affected string
	// Merge is set when a row keyed by To already exists, or another row
	// here takes the key first: this one folds into it.
	Merge bool
}

// RespellReport is what Respell found, and what it moved.
type RespellReport struct {
	Names     []NameRespelling
	Sightings []SightingRespelling
	// Samples and Refs count the rows that name a folded name: the rows a
	// look would move, or that an applied run moved.
	Samples, Refs int64
}

// Respell finds the names and sighting subjects of the given purl types whose
// stored spelling is not NameOf's and, with apply, moves them onto it.
//
// A name whose new spelling is free is renamed. One whose new spelling is
// taken folds into that row: its samples and refs move over and the row is
// deleted. A sighting is re-keyed, or, when its new key is taken, folds into
// that row, which keeps its own claim and gains the earlier first_seen and
// attempted_at of the two (an attempt on either spelling fetched the same
// thing). The files the moved claims and names now meet are cited after the
// commit, as every sighting writer does.
//
// The plan is read in the transaction that applies it. A writer that adds a
// row in the way between the two fails the run, which is safe to repeat. Run
// it only once every writer spells names the new way, or they will write the
// old spelling back.
func (st *Store) Respell(ctx context.Context, types []string, apply bool) (RespellReport, error) {
	patterns, err := typePatterns(types)
	if err != nil {
		return RespellReport{}, err
	}
	mode := pgx.TxOptions{AccessMode: pgx.ReadOnly}
	if apply {
		mode = pgx.TxOptions{}
	}
	tx, err := st.pool.BeginTx(ctx, mode)
	if err != nil {
		return RespellReport{}, fmt.Errorf("store: respell: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() //nolint:errcheck // a no-op after Commit

	r, err := planRespell(ctx, tx, patterns)
	if err != nil {
		return RespellReport{}, fmt.Errorf("store: respell: %w", err)
	}
	if !apply || len(r.Names)+len(r.Sightings) == 0 {
		return r, nil
	}
	if err := r.apply(ctx, tx); err != nil {
		return RespellReport{}, fmt.Errorf("store: respell: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RespellReport{}, fmt.Errorf("store: respell: %w", err)
	}
	slog.InfoContext(ctx, "store: respelled", "types", types, "names", len(r.Names),
		"sightings", len(r.Sightings), "samples", r.Samples, "refs", r.Refs)
	if err := st.citeRespelled(ctx, r); err != nil {
		return r, fmt.Errorf("store: respell: committed, but %w", err)
	}
	return r, nil
}

// typePatterns returns a LIKE pattern for each purl type's names.
func typePatterns(types []string) ([]string, error) {
	if len(types) == 0 {
		return nil, errors.New("store: respell: no purl types given")
	}
	patterns := make([]string, len(types))
	for i, t := range types {
		// A type is letters, digits, '.' and '-' (purl-spec), so it holds no
		// LIKE wildcard; anything else is refused rather than escaped.
		if t == "" || t[0] < 'a' || t[0] > 'z' {
			return nil, fmt.Errorf("store: respell: %q is not a purl type", t)
		}
		for j := range len(t) {
			if c := t[j]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' {
				return nil, fmt.Errorf("store: respell: %q is not a purl type", t)
			}
		}
		patterns[i] = "pkg:" + t + "/%"
	}
	return patterns, nil
}

// planRespell reads what Respell would move. Rows are read in key order, so
// the first spelling of a name or key to arrive is the one that takes it.
func planRespell(ctx context.Context, tx pgx.Tx, patterns []string) (RespellReport, error) {
	var r RespellReport
	rows, err := tx.Query(ctx, `SELECT id, name FROM names WHERE name LIKE ANY ($1) ORDER BY id`, patterns)
	if err != nil {
		return r, fmt.Errorf("names: %w", err)
	}
	r.Names, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (NameRespelling, error) {
		var n NameRespelling
		err := row.Scan(&n.ID, &n.From)
		n.To = NameOf(n.From)
		return n, err
	})
	if err != nil {
		return r, fmt.Errorf("names: %w", err)
	}
	r.Names = slices.DeleteFunc(r.Names, func(n NameRespelling) bool { return n.To == n.From })

	taken := map[string]int64{}
	tos := make([]string, len(r.Names))
	for i := range r.Names {
		tos[i] = r.Names[i].To
	}
	rows, err = tx.Query(ctx, `SELECT name, id FROM names WHERE name = ANY ($1)`, tos)
	if err != nil {
		return r, fmt.Errorf("names: %w", err)
	}
	var name string
	var id int64
	if _, err := pgx.ForEachRow(rows, []any{&name, &id}, func() error { taken[name] = id; return nil }); err != nil {
		return r, fmt.Errorf("names: %w", err)
	}
	var folded []int64
	for i := range r.Names {
		n := &r.Names[i]
		if into, ok := taken[n.To]; ok {
			n.Into = into
			folded = append(folded, n.ID)
		} else {
			taken[n.To] = n.ID
		}
	}
	if len(folded) > 0 {
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM samples WHERE name_id = ANY ($1)),
				(SELECT count(*) FROM refs WHERE name_id = ANY ($1))`, folded).Scan(&r.Samples, &r.Refs); err != nil {
			return r, fmt.Errorf("names: %w", err)
		}
	}

	rows, err = tx.Query(ctx, `SELECT subject, source, affected FROM sightings
		WHERE subject LIKE ANY ($1) ORDER BY subject, source, affected`, patterns)
	if err != nil {
		return r, fmt.Errorf("sightings: %w", err)
	}
	r.Sightings, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (SightingRespelling, error) {
		var g SightingRespelling
		err := row.Scan(&g.Key.Subject, &g.Key.Source, &g.Key.Affected)
		g.To, g.Affected = NameOf(g.Key.Subject), pkgparse.DecodeVersion(g.Key.Affected)
		return g, err
	})
	if err != nil {
		return r, fmt.Errorf("sightings: %w", err)
	}
	r.Sightings = slices.DeleteFunc(r.Sightings, func(g SightingRespelling) bool { return g.To == g.Key.Subject && g.Affected == g.Key.Affected })
	if len(r.Sightings) == 0 {
		return r, nil
	}

	keys := make([]SightingKey, len(r.Sightings))
	for i, g := range r.Sightings {
		keys[i] = SightingKey{Source: g.Key.Source, Subject: g.To, Affected: g.Affected}
	}
	sources, subjects, affected := keyColumns(keys)
	rows, err = tx.Query(ctx, `SELECT g.subject, g.source, g.affected FROM sightings g
		JOIN unnest($1::text[], $2::text[], $3::text[]) AS k(source, subject, affected)
		ON (g.subject, g.source, g.affected) = (k.subject, k.source, k.affected)`, sources, subjects, affected)
	if err != nil {
		return r, fmt.Errorf("sightings: %w", err)
	}
	keyTaken := map[SightingKey]bool{}
	var k SightingKey
	if _, err := pgx.ForEachRow(rows, []any{&k.Subject, &k.Source, &k.Affected}, func() error {
		keyTaken[k] = true
		return nil
	}); err != nil {
		return r, fmt.Errorf("sightings: %w", err)
	}
	for i := range r.Sightings {
		g := &r.Sightings[i]
		to := SightingKey{Source: g.Key.Source, Subject: g.To, Affected: g.Affected}
		g.Merge = keyTaken[to]
		keyTaken[to] = true
	}
	return r, nil
}

// apply carries out the plan in tx.
func (r *RespellReport) apply(ctx context.Context, tx pgx.Tx) error {
	var oldIDs, intoIDs, renameIDs []int64
	var renameTo []string
	for _, n := range r.Names {
		if n.Into != 0 {
			oldIDs, intoIDs = append(oldIDs, n.ID), append(intoIDs, n.Into)
		} else {
			renameIDs, renameTo = append(renameIDs, n.ID), append(renameTo, n.To)
		}
	}
	if len(oldIDs) > 0 {
		// Samples are locked in digest order, the order every writer takes them.
		tag, err := tx.Exec(ctx, `UPDATE samples s SET name_id = k.new_id FROM (
				SELECT s.id, m.new_id FROM samples s
				JOIN unnest($1::bigint[], $2::bigint[]) AS m(old_id, new_id) ON s.name_id = m.old_id
				ORDER BY s.sha256 FOR NO KEY UPDATE OF s) k
			WHERE s.id = k.id`, oldIDs, intoIDs)
		if err != nil {
			return fmt.Errorf("samples: %w", err)
		}
		r.Samples = tag.RowsAffected()
		// name_id is part of a ref's key, and the folded-into name may already
		// hold the same ref; that one stands.
		if tag, err = tx.Exec(ctx, `INSERT INTO refs (sample_id, name_id, version, kind, requested, fetched)
			SELECT r.sample_id, m.new_id, r.version, r.kind, r.requested, r.fetched
			FROM refs r JOIN unnest($1::bigint[], $2::bigint[]) AS m(old_id, new_id) ON r.name_id = m.old_id
			ORDER BY r.sample_id, m.new_id, r.version, r.kind
			ON CONFLICT (sample_id, name_id, version, kind) DO NOTHING`, oldIDs, intoIDs); err != nil {
			return fmt.Errorf("refs: %w", err)
		}
		r.Refs = tag.RowsAffected()
		if _, err := tx.Exec(ctx, `DELETE FROM refs WHERE name_id = ANY ($1)`, oldIDs); err != nil {
			return fmt.Errorf("refs: %w", err)
		}
		if _, err := tx.Exec(ctx, `WITH old AS (DELETE FROM sample_releases WHERE name_id = ANY ($1) RETURNING name_id, version, sample_id)
			INSERT INTO sample_releases (name_id, version, sample_id)
			SELECT DISTINCT m.new_id, o.version, o.sample_id
			FROM old o JOIN unnest($1::bigint[], $2::bigint[]) AS m(old_id, new_id) ON o.name_id = m.old_id
			ON CONFLICT DO NOTHING`, oldIDs, intoIDs); err != nil {
			return fmt.Errorf("releases: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM names WHERE id = ANY ($1)`, oldIDs); err != nil {
			return fmt.Errorf("names: %w", err)
		}
	}
	if len(renameIDs) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE names n SET name = m.name
			FROM unnest($1::bigint[], $2::text[]) AS m(id, name) WHERE n.id = m.id`, renameIDs, renameTo); err != nil {
			return fmt.Errorf("names: %w", err)
		}
	}
	for _, g := range r.Sightings {
		k := g.Key
		if !g.Merge {
			if _, err := tx.Exec(ctx, `UPDATE sightings SET subject = $4, affected = $5
				WHERE subject = $1 AND source = $2 AND affected = $3`, k.Subject, k.Source, k.Affected, g.To, g.Affected); err != nil {
				return fmt.Errorf("sightings: %w", err)
			}
			continue
		}
		if _, err := tx.Exec(ctx, `WITH old AS (
				DELETE FROM sightings WHERE subject = $1 AND source = $2 AND affected = $3
				RETURNING first_seen, attempted_at)
			UPDATE sightings g SET first_seen = least(g.first_seen, old.first_seen),
				attempted_at = least(g.attempted_at, old.attempted_at)
			FROM old WHERE g.subject = $4 AND g.source = $2 AND g.affected = $5`,
			k.Subject, k.Source, k.Affected, g.To, g.Affected); err != nil {
			return fmt.Errorf("sightings: %w", err)
		}
	}
	return nil
}

// citeRespelled cites the files that the claims on every respelled subject
// and name now meet.
func (st *Store) citeRespelled(ctx context.Context, r RespellReport) error {
	subjects := make([]string, 0, len(r.Names)+len(r.Sightings))
	for _, n := range r.Names {
		subjects = append(subjects, n.To)
	}
	for _, g := range r.Sightings {
		subjects = append(subjects, g.To)
	}
	slices.Sort(subjects)
	subjects = slices.Compact(subjects)
	rows, err := st.pool.Query(ctx, `SELECT subject, affected FROM sightings WHERE subject = ANY ($1)`, subjects)
	if err != nil {
		return fmt.Errorf("cite: %w", err)
	}
	claims, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Claim])
	if err != nil {
		return fmt.Errorf("cite: %w", err)
	}
	return st.Cite(ctx, claims)
}
