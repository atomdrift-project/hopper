package store

import (
	"context"
	"log/slog"
	"time"

	"github.com/atomdrift-project/hopper/scanresult"
)

// rulesetsDDL makes the rulesets table, for Upgrade; schema.sql spells the
// same table for a new database.
const rulesetsDDL = `CREATE TABLE rulesets (
	ruleset      text PRIMARY KEY,
	committed_at timestamptz NOT NULL,
	feed         text NOT NULL CHECK (feed IN ('zero-day', 'supporter', 'oss')))`

// feeds are the rule feeds a stamp may name.
var feeds = map[string]bool{"zero-day": true, "supporter": true, "oss": true}

// noteRuleset records when the traits behind stamp's ruleset were committed,
// and their feed, the first time an upload says both and hopper can read
// them. A ruleset's feed never changes (supporter republishes zero-day's), so
// the first word stands. It runs after the result is written, outside its
// transaction: losing it costs a date, never a verdict.
func (st *Store) noteRuleset(ctx context.Context, s scanresult.Stamp) {
	if !feeds[s.Feed] || s.Ruleset == "" {
		return
	}
	if _, seen := st.noted.Load(s.Ruleset); seen {
		return
	}
	committed, err := time.Parse(time.RFC3339, s.RulesetAt)
	if err != nil {
		return
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO rulesets (ruleset, committed_at, feed) VALUES ($1, $2, $3)
		ON CONFLICT (ruleset) DO NOTHING`, s.Ruleset, committed.UTC(), s.Feed); err != nil {
		slog.WarnContext(ctx, "store: ruleset not recorded", "ruleset", s.Ruleset, "error", err)
		return
	}
	st.noted.Store(s.Ruleset, struct{}{})
}

// RulesetDate is when a ruleset's traits were committed, and the feed that
// carried them.
type RulesetDate struct {
	Committed time.Time
	Feed      string
}

// RulesetDates dates the rulesets that workers name by a prefix of the
// commit: older workers report five characters, newer ones the whole commit.
// A prefix no recorded ruleset starts with is absent from the result. One
// that several start with takes the newest, so a collision can hide a stale
// worker but never page for a current one; whole commits do not collide.
// Callers pass only hex prefixes.
func (st *Store) RulesetDates(ctx context.Context, prefixes []string) (map[string]RulesetDate, error) {
	out := map[string]RulesetDate{}
	if len(prefixes) == 0 {
		return out, nil
	}
	rows, err := st.pool.Query(ctx, `SELECT DISTINCT ON (p) p, r.committed_at, r.feed
		FROM unnest($1::text[]) AS p
		JOIN rulesets r ON left(r.ruleset, length(p)) = p
		ORDER BY p, r.committed_at DESC`, prefixes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var prefix string
		var d RulesetDate
		if err := rows.Scan(&prefix, &d.Committed, &d.Feed); err != nil {
			return nil, err
		}
		d.Committed = d.Committed.UTC()
		out[prefix] = d
	}
	return out, rows.Err()
}
