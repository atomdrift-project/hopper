package store

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
)

// ExportReferenceGood writes the exact catalog hashes that have neither a
// sample record nor a hash sighting. The sources are compared in sorted order
// against one read-only corpus snapshot, outside the lookup request path.
func (st *Store) ExportReferenceGood(ctx context.Context, in io.Reader, out io.Writer) (int64, time.Time, error) {
	var n int64
	var asOf time.Time
	err := pgx.BeginTxFunc(ctx, st.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var fresh bool
		if err := tx.QueryRow(ctx, `SELECT transaction_timestamp(), EXISTS (
			SELECT 1 FROM scans WHERE scanned_at >= transaction_timestamp() - INTERVAL '2 days')`).Scan(&asOf, &fresh); err != nil {
			return err
		}
		if !fresh {
			return errors.New("reference export requires a corpus with scans in the last two days")
		}
		sightings, err := sightingDigests(ctx, tx)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT sha256 FROM samples ORDER BY sha256`)
		if err != nil {
			return err
		}
		defer rows.Close()
		n, err = exportUnobserved(readDigests(bufio.NewReaderSize(in, 1<<20)), out, rowDigests(rows), readDigests(sightings))
		return err
	})
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("export reference good: %w", err)
	}
	return n, asOf.UTC(), nil
}

func exportUnobserved(catalog nextDigest, out io.Writer, exclusions ...nextDigest) (int64, error) {
	type cursor struct {
		next nextDigest
		key  [digestBytes]byte
		more bool
	}
	cursors := make([]cursor, 0, len(exclusions))
	for _, next := range exclusions {
		key, err := next()
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		cursors = append(cursors, cursor{key: key, next: next, more: err == nil})
	}
	var count, seen int64
	var last [digestBytes]byte
	for {
		key, err := catalog()
		if errors.Is(err, io.EOF) {
			return count, nil
		}
		if err != nil {
			return 0, err
		}
		if seen > 0 && bytes.Compare(last[:], key[:]) >= 0 {
			return 0, fmt.Errorf("reference input is unsorted or repeated at digest %d", seen+1)
		}
		last = key
		seen++
		excluded := false
		for i := range cursors {
			c := &cursors[i]
			for c.more && bytes.Compare(c.key[:], key[:]) < 0 {
				c.key, err = c.next()
				if err != nil && !errors.Is(err, io.EOF) {
					return 0, err
				}
				c.more = err == nil
			}
			excluded = excluded || (c.more && c.key == key)
		}
		if !excluded {
			if _, err := out.Write(key[:]); err != nil {
				return 0, err
			}
			count++
		}
	}
}
