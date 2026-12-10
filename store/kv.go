package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// KVGet returns a small fact hopper keeps about itself, or "" when key holds
// none.
func (st *Store) KVGet(ctx context.Context, key string) (string, error) {
	var value string
	err := st.pool.QueryRow(ctx, `SELECT value FROM hopper_kv WHERE key = $1`, key).Scan(&value)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("store: kv get %q: %w", key, err)
	}
	return value, nil
}

// KVSet stores value under key, replacing any it held.
func (st *Store) KVSet(ctx context.Context, key, value string) error {
	_, err := st.pool.Exec(ctx, `INSERT INTO hopper_kv (key, value) VALUES ($1, $2)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	if err != nil {
		return fmt.Errorf("store: kv set %q: %w", key, err)
	}
	return nil
}

// LatestScanned returns when a file was last scanned, zero when none has been.
func (st *Store) LatestScanned(ctx context.Context) (time.Time, error) {
	var at *time.Time
	if err := st.pool.QueryRow(ctx, `SELECT max(scanned_at) FROM scans`).Scan(&at); err != nil {
		return time.Time{}, fmt.Errorf("store: latest scanned: %w", err)
	}
	if at == nil {
		return time.Time{}, nil
	}
	return at.UTC(), nil
}

// LegacyKV reads key from the legacy public.hopper_kv, "" when it or the table
// is gone. It carries the reconcile stamps over until the store holds its own.
func (st *Store) LegacyKV(ctx context.Context, key string) (string, error) {
	var value string
	err := st.pool.QueryRow(ctx, `SELECT value FROM public.hopper_kv WHERE key = $1`, key).Scan(&value)
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "42P01" { // undefined_table
		return "", nil
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("store: legacy kv get %q: %w", key, err)
	}
	return value, nil
}
