package store

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"

	"github.com/atomdrift-project/hopper/mol"
	"github.com/jackc/pgx/v5"
)

// maxMol bounds the molecule a summary carries. Formulas run to a few dozen
// bytes; a longer one is kept out rather than widening the row, which is
// stored inline (see verdicts in schema.sql).
const maxMol = 256

// moleculeOf returns the malecule formula atomscan's report states, and its
// shape (mol.Shape): both empty when the report states none, or one that is
// not a formula. The formula is the report's top-level "mol".
func moleculeOf(report []byte) (formula, shape string) {
	if len(report) == 0 {
		return "", ""
	}
	var r struct {
		Mol string `json:"mol"`
	}
	if json.Unmarshal(report, &r) != nil || len(r.Mol) > maxMol {
		return "", ""
	}
	if shape = mol.Shape(r.Mol); shape == "" {
		return "", ""
	}
	return r.Mol, shape
}

// shapeIndexDDL indexes atomscan's verdicts by the shape of their molecule,
// for the feed's shape filter (FeedQuery.Shape). The predicate keeps the
// verdicts with no molecule out; feedSQL spells it out so the planner can
// use the index.
const shapeIndexDDL = `CREATE INDEX CONCURRENTLY verdicts_shape ON verdicts ((summary->>'shape'), sample_id)
	WHERE scanner_id = 1 AND summary ? 'shape'`

// FillShapes writes the molecule and its shape into the summary of
// atomscan's verdicts that have a report and lack them, reading up to limit
// verdicts past sample id after. Writers add both as they store a report, so
// this is for the verdicts stored before they did. A verdict whose report
// changed since it was read is left to the writer that changed it. It
// returns the last sample id it read, after itself when none is left, and
// how many verdicts it filled.
func (st *Store) FillShapes(ctx context.Context, after int64, limit int) (last int64, filled int64, err error) {
	rows, err := st.pool.Query(ctx, `SELECT sample_id, digest, detail FROM verdicts
		WHERE sample_id > $1 AND scanner_id = $2 AND detail IS NOT NULL
		  AND (summary IS NULL OR NOT summary ? 'shape')
		ORDER BY sample_id LIMIT $3`, after, atomscan, limit)
	if err != nil {
		return after, 0, fmt.Errorf("store: fill shapes: %w", err)
	}
	var (
		id               int64
		digest, packed   []byte
		ids              []int64
		digests          [][]byte
		formulas, shapes []string
	)
	last = after
	_, err = pgx.ForEachRow(rows, []any{&id, &digest, &packed}, func() error {
		last = id
		report, err := st.dec.DecodeAll(packed, nil)
		if err != nil {
			// One unreadable report must not stop the walk past it.
			slog.WarnContext(ctx, "store: fill shapes: unreadable report", "sample_id", id, "error", err)
			return nil
		}
		if formula, shape := moleculeOf(report); shape != "" {
			ids, digests = append(ids, id), append(digests, slices.Clone(digest))
			formulas, shapes = append(formulas, formula), append(shapes, shape)
		}
		return nil
	})
	if err != nil {
		return after, 0, fmt.Errorf("store: fill shapes: %w", err)
	}
	if len(ids) == 0 {
		return last, 0, nil
	}
	tag, err := st.pool.Exec(ctx, `UPDATE verdicts v
		SET summary = coalesce(v.summary, '{}') || jsonb_build_object('mol', u.mol, 'shape', u.shape)
		FROM unnest($1::bigint[], $2::bytea[], $3::text[], $4::text[]) AS u(sample_id, digest, mol, shape)
		WHERE v.sample_id = u.sample_id AND v.scanner_id = $5 AND v.digest = u.digest`,
		ids, digests, formulas, shapes, atomscan)
	if err != nil {
		return after, 0, fmt.Errorf("store: fill shapes: %w", err)
	}
	return last, tag.RowsAffected(), nil
}
