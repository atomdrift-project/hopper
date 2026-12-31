package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ClamAVSource identifies evidence imported from the ClamAV signature feed.
const ClamAVSource = "clamav-db"

// ReplaceClamAV commits a complete verified ClamAV snapshot. The temporary
// table keeps the transaction's memory and parameters independent of feed size.
func (st *Store) ReplaceClamAV(ctx context.Context, publishedAt time.Time, rows pgx.CopyFromSource) (int64, error) {
	var changed int64
	err := pgx.BeginFunc(ctx, st.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1)::bigint)`, ClamAVSource); err != nil {
			return err
		}
		var active *time.Time
		if err := tx.QueryRow(ctx, `SELECT max(published_at) FROM sightings WHERE source = $1`, ClamAVSource).Scan(&active); err != nil {
			return err
		}
		if active != nil && publishedAt.Before(*active) {
			return fmt.Errorf("ClamAV snapshot predates the active snapshot (%s)", active.UTC().Format(time.RFC3339))
		}
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE clamav_snapshot (
			subject text PRIMARY KEY, claim text NOT NULL, note text NOT NULL
		) ON COMMIT DROP`); err != nil {
			return err
		}
		n, err := tx.CopyFrom(ctx, pgx.Identifier{"pg_temp", "clamav_snapshot"}, []string{"subject", "claim", "note"}, rows)
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("empty ClamAV snapshot")
		}
		if _, err := tx.Exec(ctx, `ANALYZE pg_temp.clamav_snapshot`); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO sightings
			(subject, source, operator, claim, note, url, relayer, published_at, first_seen, attempted_at)
			SELECT subject, $1, 'talos', claim, note, $2, 'forager', $3, $3, now() FROM pg_temp.clamav_snapshot ORDER BY subject
			ON CONFLICT (subject, source, affected) DO UPDATE SET claim = excluded.claim,
				note = excluded.note, published_at = excluded.published_at, attempted_at = excluded.attempted_at
			WHERE (sightings.claim, sightings.note, sightings.published_at) IS DISTINCT FROM
				(excluded.claim, excluded.note, excluded.published_at)`, ClamAVSource,
			"https://docs.clamav.net/manual/Signatures/HashSignatures.html", publishedAt)
		if err != nil {
			return err
		}
		changed = tag.RowsAffected()
		if _, err := tx.Exec(ctx, `UPDATE samples s SET cited = true FROM pg_temp.clamav_snapshot c
			WHERE s.sha256 = decode(c.subject, 'hex') AND NOT s.cited AND c.claim IN ('malicious', 'suspicious')`); err != nil {
			return err
		}
		tag, err = tx.Exec(ctx, `DELETE FROM sightings g WHERE g.source = $1 AND g.affected = ''
			AND NOT EXISTS (SELECT 1 FROM pg_temp.clamav_snapshot n WHERE n.subject = g.subject)`, ClamAVSource)
		if err != nil {
			return err
		}
		changed += tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("replace ClamAV snapshot: %w", err)
	}
	return changed, nil
}
