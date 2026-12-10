package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ReplicationLag is how far behind its publisher this database's subscription
// is: when the apply worker last reported progress. known is false when there
// is no subscription, no apply worker, or no privilege to see it: "I cannot
// tell you" and "I am current" must not be the same answer to a caller
// deciding whether to trust an absence.
func (st *Store) ReplicationLag(ctx context.Context) (lag time.Duration, known bool, err error) {
	var secs *int64
	err = st.pool.QueryRow(ctx, `SELECT EXTRACT(EPOCH FROM (now() - a.latest_end_time))::bigint
		FROM pg_stat_subscription a
		WHERE a.relid IS NULL AND a.pid IS NOT NULL
		ORDER BY a.latest_end_time DESC NULLS LAST
		LIMIT 1`).Scan(&secs)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return 0, false, nil // a publisher has no replication lag
	case err != nil:
		return 0, false, fmt.Errorf("store: replication lag: %w", err)
	case secs == nil:
		return 0, false, nil
	}
	// Clocks disagree; being fractionally ahead is not negative lag.
	return time.Duration(max(*secs, 0)) * time.Second, true, nil
}
