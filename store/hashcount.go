package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// HashCount is the distinct digest coverage at a single corpus snapshot.
type HashCount struct {
	Total int64 `json:"total"`
	AsOf  int64 `json:"as_of"` // Unix milliseconds
}

// HashCountSnapshotKey stores the published count in the replicated Hopper KV table.
const HashCountSnapshotKey = "known_hash_count"

const digestBytes = 32

// CountHashes merges SHA-256 keys from samples, sightings, and each sorted
// binary reference export. Sighting keys fit in memory. The larger inputs
// stream once in key order. Call this off the API request path.
func (st *Store) CountHashes(ctx context.Context, references []io.Reader) (HashCount, error) {
	var count HashCount
	err := pgx.BeginTxFunc(ctx, st.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var at time.Time
		var haveCatalogs, haveActivity, haveCompact bool
		const availability = `SELECT transaction_timestamp(), to_regclass('known_hashes') IS NOT NULL,
			EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('known_hashes')
				AND attname='active' AND NOT attisdropped),
			to_regclass('known_hash_sightings') IS NOT NULL AND ` + compactKnownHashesReady
		if err := tx.QueryRow(ctx, availability).Scan(&at, &haveCatalogs, &haveActivity, &haveCompact); err != nil {
			return err
		}
		count.AsOf = at.UnixMilli()
		sightings, err := sightingDigests(ctx, tx)
		if err != nil {
			return err
		}
		var query string
		switch {
		case haveCompact:
			query = `SELECT sha256 FROM samples UNION ALL SELECT sha256 FROM known_hash_sightings WHERE active ORDER BY sha256`
		case haveActivity:
			query = `SELECT sha256 FROM samples UNION ALL SELECT sha256 FROM known_hashes WHERE active ORDER BY sha256`
		case haveCatalogs:
			query = `SELECT sha256 FROM samples UNION ALL SELECT sha256 FROM known_hashes ORDER BY sha256`
		default:
			query = `SELECT sha256 FROM samples ORDER BY sha256`
		}
		rows, err := tx.Query(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		streams := []nextDigest{rowDigests(rows), readDigests(sightings)}
		for _, r := range references {
			streams = append(streams, readDigests(bufio.NewReaderSize(r, 256<<10)))
		}
		count.Total, err = countDigestUnion(streams)
		return err
	})
	if err != nil {
		return HashCount{}, fmt.Errorf("store: count hashes: %w", err)
	}
	return count, nil
}

func sightingDigests(ctx context.Context, tx pgx.Tx) (*bytes.Buffer, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT subject COLLATE "C" AS digest FROM sightings
		WHERE subject ~ '^[0-9a-f]{64}$' ORDER BY digest`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys bytes.Buffer
	var digest [digestBytes]byte
	for rows.Next() {
		var subject string
		if err := rows.Scan(&subject); err != nil {
			return nil, err
		}
		if _, err := hex.Decode(digest[:], []byte(subject)); err != nil {
			return nil, err
		}
		keys.Write(digest[:])
	}
	return &keys, rows.Err()
}

type nextDigest func() ([digestBytes]byte, error)

func rowDigests(rows pgx.Rows) nextDigest {
	var digest pgtype.DriverBytes
	return func() ([digestBytes]byte, error) {
		var key [digestBytes]byte
		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return key, err
			}
			return key, io.EOF
		}
		err := rows.Scan(&digest)
		copy(key[:], digest)
		return key, err
	}
}

func readDigests(r io.Reader) nextDigest {
	return func() ([digestBytes]byte, error) {
		var digest [digestBytes]byte
		_, err := io.ReadFull(r, digest[:])
		return digest, err
	}
}

func countDigestUnion(inputs []nextDigest) (int64, error) {
	type stream struct {
		next nextDigest
		key  [digestBytes]byte
	}
	var active []stream
	for _, next := range inputs {
		key, err := next()
		if errors.Is(err, io.EOF) {
			continue
		}
		if err != nil {
			return 0, err
		}
		active = append(active, stream{next: next, key: key})
	}
	var count int64
	var last [digestBytes]byte
	for len(active) > 0 {
		i := 0
		for j := 1; j < len(active); j++ {
			if bytes.Compare(active[j].key[:], active[i].key[:]) < 0 {
				i = j
			}
		}
		key := active[i].key
		if count == 0 || key != last {
			count++
			last = key
		}
		next, err := active[i].next()
		switch {
		case errors.Is(err, io.EOF):
			active[i] = active[len(active)-1]
			active = active[:len(active)-1]
		case err != nil:
			return 0, err
		case bytes.Compare(next[:], key[:]) < 0:
			return 0, fmt.Errorf("hash export is not in SHA-256 order: %x after %x", next, key)
		default:
			active[i].key = next
		}
	}
	return count, nil
}
