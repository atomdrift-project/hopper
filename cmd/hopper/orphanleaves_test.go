package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
	"time"
)

// A look reports every orphan leaf across batches and drops none; an apply
// then drops them all, in batches, and writes where their bytes were.
func TestDropOrphanLeavesWalksBatches(t *testing.T) {
	_, st, pool := verdictAPI(t)
	ctx := t.Context()
	for _, name := range []string{"a.py-embedded-python.0x1", "b.sh-embedded-shell.0x2", "c.js-decoded-javascript.0x3"} {
		sum := sha256.Sum256([]byte(name))
		if _, err := pool.Exec(ctx, `WITH s AS (
				INSERT INTO samples (sha256, provenance)
				VALUES ($1, jsonb_build_object('artifact', jsonb_build_object('filename', $2::text),
					'fetch', jsonb_build_object('collector', 'scan+w1')))
				RETURNING id)
			INSERT INTO locations (path, sample_id) SELECT 'upload/' || $2, id FROM s`, sum[:], name); err != nil {
			t.Fatal(err)
		}
	}
	since := time.Now().Add(-time.Hour)
	run := func(apply bool) (found, paths int, written string) {
		t.Helper()
		var buf bytes.Buffer
		w := bufio.NewWriter(&buf)
		found, paths, err := dropOrphanLeaves(ctx, st, since, 2, apply, w)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		return found, paths, buf.String()
	}
	samples := func() int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM samples`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if found, paths, written := run(false); found != 3 || paths != 3 || strings.Count(written, "\n") != 3 || samples() != 3 {
		t.Fatalf("look: %d found, %d paths, %d samples left, wrote %q; want 3, 3, 3", found, paths, samples(), written)
	}
	found, paths, written := run(true)
	if found != 3 || paths != 3 || samples() != 0 {
		t.Fatalf("apply: %d found, %d paths, %d samples left; want 3, 3, 0", found, paths, samples())
	}
	if !strings.Contains(written, "upload/b.sh-embedded-shell.0x2\n") {
		t.Errorf("apply wrote %q; want every stored path", written)
	}
}
