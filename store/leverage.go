package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Leverage ranking: collimator's list of the benign-labelled files that most
// decide its model's default false-positive budget (collimator
// scripts/triage_default_leverage.py, LEVEL_PLAN.md). A level is a
// population-weighted false-positive rate measured on held-out dev files, and
// a few dozen of them carry most of it; others hold a file type's cut up. A
// wrong benign label among them costs recall across a whole file type, so the
// leverage queue asks the label question of them in collimator's order.
//
// Shaped like popular_packages: one ranked table an outside producer refreshes.
// Collimator posts a whole ranking after each ladder run and it replaces the
// last; rows are keyed by sample, so a ranking names only files hopper holds.

// leverageRanksDDL makes the table, for Upgrade; schema.sql spells the same
// table for a new database.
const leverageRanksDDL = `CREATE TABLE leverage_ranks (
	sample_id  bigint PRIMARY KEY,
	rank       integer NOT NULL,
	points     double precision NOT NULL,
	channel    text NOT NULL CHECK (channel IN ('fp', 'cut')),
	detail     text NOT NULL,
	source     text NOT NULL,
	updated_at timestamptz NOT NULL DEFAULT now())`

// LeverageRow is one ranked file.
type LeverageRow struct {
	SHA256  []byte
	Rank    int
	Points  float64 // recall points at the default (collimator's 10:1 trade)
	Channel string  // "fp": fires at the default; "cut": holds its file type's cut
	Detail  string
}

// SetLeverage replaces the ranking with rows, recording source (the model and
// default it was judged at), and reports how many rows name a file hopper
// holds. Posting it again is harmless.
func (st *Store) SetLeverage(ctx context.Context, source string, rows []LeverageRow) (matched int, err error) {
	shas := make([][]byte, len(rows))
	ranks := make([]int32, len(rows))
	points := make([]float64, len(rows))
	channels := make([]string, len(rows))
	details := make([]string, len(rows))
	for i, row := range rows {
		shas[i], ranks[i], points[i], channels[i], details[i] = row.SHA256, int32(row.Rank), row.Points, row.Channel, row.Detail //nolint:gosec // ranks are validated small positive integers
	}
	err = pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM leverage_ranks`); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO leverage_ranks (sample_id, rank, points, channel, detail, source)
			SELECT s.id, t.rank, t.points, t.channel, t.detail, $1
			FROM unnest($2::bytea[], $3::integer[], $4::double precision[], $5::text[], $6::text[])
			     AS t(sha, rank, points, channel, detail)
			JOIN samples s ON s.sha256 = t.sha
			ON CONFLICT DO NOTHING`, source, shas, ranks, points, channels, details)
		matched = int(tag.RowsAffected())
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: set leverage from %s: %w", source, err)
	}
	return matched, nil
}

// leverage: the ranking's files that are still labelled good, in its order. A
// report from this queue or from highest (the same label question) retires a
// file for good; a relabel drops it, since the label is no longer good; a
// "missing" report parks it for 96 hours.
func leverage(ctx context.Context, st *Store, queue string, n int, excluded [][]byte, _ int) ([]int64, error) {
	return st.sampleIDs(ctx, `SELECT s.id FROM leverage_ranks k
		JOIN samples s ON s.id = k.sample_id
		JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
		LEFT JOIN scans sc ON sc.sample_id = s.id
		WHERE s.label = 'good' AND `+triageShared+` AND `+triageServable+` AND `+triageSettled+`
		  AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id
		                  AND (r.report_type IN ($1, 'highest')
		                    OR (r.report_type = 'missing' AND r.created_at > now() - interval '96 hours')))
		ORDER BY k.rank, s.id LIMIT $3`,
		queue, excluded, n)
}
