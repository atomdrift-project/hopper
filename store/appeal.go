package store

import (
	"context"
	"fmt"
)

// Appeals: a customer's claim, relayed by beamline through a scan worker,
// that the verdict it was served on a file is a false positive. One row per
// organisation and file. The appeal queue hands out the files with an open
// appeal, and cyclotron's report of type "appeal" closes every appeal made
// before it. Each organisation gets one review per file: an appeal repeated
// after its review does not reopen it.

// appealsDDL makes the table, for Upgrade; schema.sql spells the same table
// for a new database.
const appealsDDL = `CREATE TABLE appeals (
	sample_id  bigint NOT NULL REFERENCES samples (id) ON DELETE CASCADE,
	oid        text   NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (sample_id, oid))`

// What Store.Appeal decided about an appeal.
const (
	AppealUnanalyzed = "unanalyzed" // hopper holds no such file
	AppealCleared    = "cleared"    // the file is already labelled good
	AppealUpheld     = "upheld"     // this organisation's appeal was reviewed and the label stands
	AppealQueued     = "queued"     // the appeal is open, newly or already
)

// Appeal records organisation oid's appeal of the verdict on the file with
// digest sha256 and reports what became of it: one of the Appeal constants.
// Only AppealQueued writes, and repeating an open appeal keeps its first
// time. One statement decides and writes, so the decision and the row agree.
func (st *Store) Appeal(ctx context.Context, sha256 []byte, oid string) (string, error) {
	var status string
	err := st.pool.QueryRow(ctx, `WITH s AS (SELECT id, label FROM samples WHERE sha256 = $1), d AS (
			SELECT CASE
				WHEN NOT EXISTS (SELECT 1 FROM s) THEN $3::text
				WHEN (SELECT label FROM s) = 'good' THEN $4
				WHEN EXISTS (SELECT 1 FROM s
				             JOIN appeals p ON p.sample_id = s.id AND p.oid = $2
				             JOIN reports r ON r.sample_id = s.id AND r.report_type = 'appeal' AND r.created_at > p.created_at)
				THEN $5
				ELSE $6 END AS status
		), ins AS (
			INSERT INTO appeals (sample_id, oid) SELECT s.id, $2 FROM s, d WHERE d.status = $6
			ON CONFLICT (sample_id, oid) DO NOTHING)
		SELECT status FROM d`, sha256, oid, AppealUnanalyzed, AppealCleared, AppealUpheld, AppealQueued).Scan(&status)
	if err != nil {
		return "", fmt.Errorf("store: appeal: %w", err)
	}
	return status, nil
}

// appeal: files with an open appeal, one some organisation made after the
// file's newest appeal report (or with no report yet), not since labelled
// good. No time window: customers' appeals bound it and judgement drains it.
// The files carrying the crit 4+ trait found on the most of them go first, so
// a batch shares one over-firing rule (as fp-trait does), then the files the
// most organisations are waiting on, then the longest wait.
//
// The open appeal is the drain ($1, the queue's name, is the report type that
// closes one), so the queue takes triageFilter rather than triageShared,
// whose cooldown would hide an appeal made after a review until the file was
// next scanned. Nor does it take triageShared's labels: a dual-use or
// inconclusive ruling is kept out of routine triage, but an appeal of one
// answered "queued" and must be heard. A "missing" report parks a file for 72
// hours.
func appeal(ctx context.Context, st *Store, sel triageSel) ([]int64, error) {
	return sel.ids(ctx, st, `WITH o AS MATERIALIZED (
			SELECT p.sample_id, count(*) AS orgs, min(p.created_at) AS since FROM appeals p -- a row per organisation
			WHERE p.created_at > coalesce((SELECT max(r.created_at) FROM reports r
			                               WHERE r.sample_id = p.sample_id AND r.report_type = $1), '-infinity')
			GROUP BY p.sample_id
		), c AS MATERIALIZED (
			SELECT s.id, o.orgs, o.since, a.summary->'top' AS top FROM o
			JOIN samples s ON s.id = o.sample_id
			JOIN verdicts a ON a.sample_id = s.id AND a.scanner_id = 1
			WHERE s.label <> 'good' AND `+triageFilter+` AND `+triageServable+` AND `+triageSettled+`
			  AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.sample_id = s.id
			                  AND r.report_type = 'missing' AND r.created_at > now() - interval '72 hours')
		), worst AS (
			SELECT e->>'id' AS trait FROM c, jsonb_array_elements(CASE WHEN jsonb_typeof(c.top) = 'array' THEN c.top END) e
			WHERE `+num("e->'crit'")+` >= 4
			GROUP BY 1 ORDER BY count(DISTINCT c.id) DESC, 1 LIMIT 1
		)
		SELECT c.id FROM c LEFT JOIN worst ON c.top @> jsonb_build_array(jsonb_build_object('id', worst.trait))
		ORDER BY worst.trait IS NULL, c.orgs DESC, c.since, c.id LIMIT $3`)
}
