package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Out-of-fold training FP ranking: collimator's list of training-partition
// (buckets 64-255) benign-labelled files that the out-of-fold ML ensemble
// flagged at or stricter than the default level (collimator
// scripts/triage_oof_fp.py). Keeps dev calibration and the locked test
// partition untouched while feeding cyclotron both label hygiene and trait
// review candidates.
//
// Shaped like leverage_ranks: one ranked table an outside producer refreshes.
// Collimator posts a whole ranking after each azoth-oof-diagnostics run and it
// replaces the last; rows are keyed by sample, so a ranking names only files
// hopper holds.

// oofFpRanksDDL makes the table, for Upgrade; schema.sql spells the same
// table for a new database.
const oofFpRanksDDL = `CREATE TABLE oof_fp_ranks (
	sample_id  bigint PRIMARY KEY,
	rank       integer NOT NULL,
	fires_at   double precision NOT NULL,
	margin     double precision NOT NULL,
	filetype   text NOT NULL,
	detail     text NOT NULL,
	source     text NOT NULL,
	updated_at timestamptz NOT NULL DEFAULT now())`

// OofFpRow is one ranked out-of-fold training false positive.
type OofFpRow struct {
	Filetype string
	Detail   string
	SHA256   []byte
	FiresAt  float64
	Margin   float64
	Rank     int
}

// SetOofFp replaces the oof-fp ranking with rows, recording source (the model
// and default level it was judged at), and reports how many rows name a file
// hopper holds. Posting it again is harmless.
func (st *Store) SetOofFp(ctx context.Context, source string, rows []OofFpRow) (matched int, err error) {
	shas := make([][]byte, len(rows))
	ranks := make([]int32, len(rows))
	firesAt := make([]float64, len(rows))
	margins := make([]float64, len(rows))
	filetypes := make([]string, len(rows))
	details := make([]string, len(rows))
	for i, row := range rows {
		ranks[i] = int32(row.Rank) //nolint:gosec // ranks are validated small positive integers
		shas[i], firesAt[i], margins[i] = row.SHA256, row.FiresAt, row.Margin
		filetypes[i], details[i] = row.Filetype, row.Detail
	}
	err = pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM oof_fp_ranks`); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO oof_fp_ranks (sample_id, rank, fires_at, margin, filetype, detail, source)
			SELECT s.id, t.rank, t.fires_at, t.margin, t.filetype, t.detail, $1
			FROM unnest($2::bytea[], $3::integer[], $4::double precision[], $5::double precision[], $6::text[], $7::text[])
			     AS t(sha, rank, fires_at, margin, filetype, detail)
			JOIN samples s ON s.sha256 = t.sha
			ON CONFLICT DO NOTHING`, source, shas, ranks, firesAt, margins, filetypes, details)
		matched = int(tag.RowsAffected())
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: set oof-fp from %s: %w", source, err)
	}
	return matched, nil
}

// oofFp: the ranking's files that are still labelled good, in its order. A
// report from this queue, leverage, or highest retires a file for good; a
// relabel drops it; a "missing" report parks it for 96 hours.
func oofFp(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	return sel.ids(ctx, st, `SELECT s.id FROM oof_fp_ranks k
		JOIN samples s ON s.id = k.sample_id
		JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
		LEFT JOIN scans sc ON sc.sample_id = s.id
		WHERE s.label = 'good' AND `+triageShared+` AND `+triageServable+` AND `+triageSettled+`
		  AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id
		                  AND (r.report_type IN ($1, 'leverage', 'highest')
		                    OR (r.report_type = 'missing' AND r.created_at > now() - interval '96 hours')))
		ORDER BY k.rank, s.id LIMIT $3`)
}
