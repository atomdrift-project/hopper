package store

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestOrphanLeaves(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	leaf := func(bytes, filename, collector string) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) {
			f.created = hour
			f.provenance = `{"artifact": {"filename": "` + filename + `"}, "fetch": {"collector": "` + collector + `"}}`
		})
	}
	world(ctx, t, st,
		leaf("orphan", "router.py-embedded-python.0x34c21", "scan+w1"),
		leaf("decoded orphan", "kworker-decoded-elf.0x40-embedded-elf.0x1f00", "scan+w2"),
		leaf("listed", "run.sh-embedded-shell.0x10", "scan+w1"),
		leaf("holder", "a.js-decoded-javascript.0x9", "scan+w1"),
		leaf("held", "inner.bin", "scan+w1"),
		with(leaf("labelled", "x.py-embedded-python.0x1", "scan+w1"), func(f *fixture) { f.label = "bad" }),
		with(leaf("packaged", "x.py-embedded-python.0x2", "scan+w1"), func(f *fixture) { f.pkg = "pkg:npm/x" }),
		with(leaf("old", "x.py-embedded-python.0x3", "scan+w1"), func(f *fixture) { f.created = 72 * hour }),
		leaf("sighted", "x.py-embedded-python.0x4", "scan+w1"),
		leaf("collected", "x.py-embedded-python.0x5", "forager"),
		leaf("published", "router.py", "scan+w1"),
		base("container", "unknown"),
	)
	list(ctx, t, st, "container", "listed")
	list(ctx, t, st, "holder", "held")
	list(ctx, t, st, "orphan") // an empty list of its own is dropped with it
	if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject) VALUES ('feed', $1)`, hexOf(digestOf("sighted"))); err != nil {
		t.Fatal(err)
	}
	since := time.Now().Add(-24 * hour)
	orphans := idsOf(ctx, t, st, "orphan", "decoded orphan")
	wantPaths := []string{"pool/decoded orphan", "pool/orphan"}

	t.Run("a look drops nothing", func(t *testing.T) {
		b, err := st.OrphanLeaves(ctx, since, 0, 10, false)
		if err != nil || !slices.Equal(b.IDs, orphans) || !slices.Equal(b.Paths, wantPaths) || b.Last != orphans[1] {
			t.Fatalf("look %+v, %v; want ids %v and paths %q", b, err, orphans, wantPaths)
		}
		if n := count(ctx, t, st, `SELECT count(*) FROM samples WHERE id = ANY($1)`, orphans); n != 2 {
			t.Errorf("%d orphans left after a look, want 2", n)
		}
	})

	t.Run("batches walk the ids in order", func(t *testing.T) {
		b, err := st.OrphanLeaves(ctx, since, 0, 1, false)
		if err != nil || !slices.Equal(b.IDs, orphans[:1]) {
			t.Fatalf("first %+v, %v", b, err)
		}
		b, err = st.OrphanLeaves(ctx, since, b.Last, 1, false)
		if err != nil || !slices.Equal(b.IDs, orphans[1:]) {
			t.Fatalf("second %+v, %v", b, err)
		}
		if b, err = st.OrphanLeaves(ctx, since, b.Last, 1, false); err != nil || len(b.IDs) != 0 || b.Last != 0 {
			t.Fatalf("third %+v, %v; want an empty batch", b, err)
		}
	})

	t.Run("a drop removes every row of the orphans and nothing else", func(t *testing.T) {
		before := count(ctx, t, st, `SELECT count(*) FROM samples`)
		b, err := st.OrphanLeaves(ctx, since, 0, 10, true)
		if err != nil || !slices.Equal(b.IDs, orphans) || !slices.Equal(sorted(b.Paths), wantPaths) {
			t.Fatalf("drop %+v, %v", b, err)
		}
		if after := count(ctx, t, st, `SELECT count(*) FROM samples`); after != before-2 {
			t.Errorf("%d samples after the drop, want %d", after, before-2)
		}
		for _, table := range append(slices.Clone(sampleTables), "locations") {
			if n := count(ctx, t, st, `SELECT count(*) FROM `+table+` WHERE sample_id = ANY($1)`, orphans); n != 0 {
				t.Errorf("%d %s rows left for the orphans", n, table)
			}
		}
		if n := count(ctx, t, st, `SELECT count(*) FROM contents WHERE parent_id = ANY($1)`, orphans); n != 0 {
			t.Errorf("%d contents rows left for the orphans", n)
		}
		if b, err := st.OrphanLeaves(ctx, since, 0, 10, true); err != nil || len(b.IDs) != 0 {
			t.Errorf("second drop %+v, %v; want nothing left", b, err)
		}
		if n := count(ctx, t, st, `SELECT count(*) FROM contents WHERE parent_id = ANY($1)`, idsOf(ctx, t, st, "holder", "container")); n != 2 {
			t.Errorf("%d member lists left, want both", n)
		}
	})
}

func count(ctx context.Context, t *testing.T, st *Store, query string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := st.pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
}

// list stores parent's list of members: children, in order.
func list(ctx context.Context, t *testing.T, st *Store, parent string, children ...string) {
	t.Helper()
	ids := make([][]byte, len(children))
	paths := make([]string, len(children))
	for i, c := range children {
		ids[i], paths[i] = digestOf(c), "x##"+c
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO contents (parent_id, listed_at, child_ids, paths)
		SELECT (SELECT id FROM samples WHERE sha256 = $1), now(),
			ARRAY(SELECT s.id FROM unnest($2::bytea[]) WITH ORDINALITY u(sha, n) JOIN samples s ON s.sha256 = u.sha ORDER BY u.n), $3`,
		digestOf(parent), ids, paths); err != nil {
		t.Fatal(err)
	}
}

// idsOf returns the ids of the samples with these bytes, in id order.
func idsOf(ctx context.Context, t *testing.T, st *Store, names ...string) []int64 {
	t.Helper()
	var ids []int64
	for _, n := range names {
		var id int64
		if err := st.pool.QueryRow(ctx, `SELECT id FROM samples WHERE sha256 = $1`, digestOf(n)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
