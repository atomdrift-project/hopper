package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

func cmdCountHashes(ctx context.Context) error {
	flags := flag.NewFlagSet("count-hashes", flag.ExitOnError)
	dsn := flags.String("db", "", "PostgreSQL DSN (defaults to DATABASE_URL)")
	schema := flags.String("store", "verdict", "schema holding the verdict tables")
	output := flags.String("output", os.Getenv("HOPPER_HASH_COUNT_FILE"), "publish a JSON count snapshot to this file")
	parseFlags(flags, os.Args[2:])
	readOnly, err := forceReadOnlyDSN(databaseDSN(*dsn))
	if err != nil {
		return err
	}
	st, pool, err := openExistingStore(ctx, readOnly, *schema)
	if err != nil {
		return err
	}
	defer pool.Close()

	var streams []io.Reader
	var files []*os.File
	defer func() {
		for _, f := range files {
			closeFileBestEffort(f.Name(), f)
		}
	}()
	for _, path := range flags.Args() {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		files = append(files, f)
		streams = append(streams, f)
	}
	count, err := st.CountHashes(ctx, streams)
	if err != nil {
		return err
	}
	if *output == "" {
		return json.NewEncoder(os.Stdout).Encode(count)
	}
	return publishHashCount(*output, count)
}

func publishHashCount(path string, count store.HashCount) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".hash-count-*")
	if err != nil {
		return err
	}
	defer removeTemporaryFile(temp)
	if err := errors.Join(json.NewEncoder(temp).Encode(count), temp.Sync(), temp.Close()); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path) //nolint:gosec // G703: the operator sets the output path, and the temp file is created beside it.
}

func (s *apiServer) handleHashCount(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var body []byte
	var err error
	if path := os.Getenv("HOPPER_HASH_COUNT_FILE"); path != "" {
		body, err = os.ReadFile(path) //nolint:gosec // G703: the snapshot path comes from server configuration.
	} else if s.results != nil {
		var value string
		value, err = s.results.KVGet(r.Context(), store.HashCountSnapshotKey)
		body = []byte(value)
	}
	if err == nil && len(body) == 0 {
		v1Error(w, http.StatusServiceUnavailable, "hash_count_pending", "The hash count snapshot is pending.")
		return
	}
	var count store.HashCount
	if err == nil {
		err = json.Unmarshal(body, &count)
	}
	if err != nil || count.AsOf <= 0 || count.Total < 0 {
		slog.WarnContext(r.Context(), "hash count snapshot unavailable", "error", err)
		v1Error(w, http.StatusServiceUnavailable, "hash_count_unavailable", "The hash count snapshot is unavailable.")
		return
	}
	v1WriteJSON(w, http.StatusOK, count)
}

// refreshHashCount publishes the daily snapshot outside the request path.
func refreshHashCount(ctx context.Context, st *store.Store, schema string) {
	if os.Getenv("HOPPER_HASH_COUNT_FILE") != "" {
		return // An operator-configured file has its own publisher.
	}
	for ctx.Err() == nil {
		now := time.Now().UTC()
		next := time.Date(now.Year(), now.Month(), now.Day(), 4, 0, 0, 0, time.UTC)
		if !next.After(now) {
			next = next.Add(24 * time.Hour)
		}
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		pollCtx, cancel := context.WithTimeout(ctx, 2*time.Hour)
		err := writeDailyHashCount(pollCtx, st, schema)
		cancel()
		if err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "daily hash count failed", "error", err)
		}
	}
}

func writeDailyHashCount(ctx context.Context, writer *store.Store, schema string) error {
	st := writer
	if raw := os.Getenv("HOPPER_HASH_COUNT_DB"); raw != "" {
		dsn, err := forceReadOnlyDSN(raw)
		if err != nil {
			return err
		}
		reader, pool, err := openExistingStore(ctx, dsn, schema)
		if err != nil {
			return err
		}
		defer pool.Close()
		st = reader
	}
	count, err := st.CountHashes(ctx, nil)
	if err != nil {
		return err
	}
	body, err := json.Marshal(count)
	if err != nil {
		return err
	}
	return writer.KVSet(ctx, store.HashCountSnapshotKey, string(body))
}
