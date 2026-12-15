package store

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func TestMoleculeOf(t *testing.T) {
	for _, tc := range []struct{ report, formula, shape string }{
		{`{"mol":"O₂(SXe)H₃(CmDbPo)","traits":[]}`, "O₂(SXe)H₃(CmDbPo)", "O(SXe)H(CmDbPo)"},
		{`{"mol":"Os"}`, "Os", "Os"},
		{`{"traits":[{"mol":"O(C)"}]}`, "", ""}, // only the report's own
		{`{"mol":"not a formula"}`, "", ""},
		{`{"mol":"` + strings.Repeat("Cm", maxMol) + `"}`, "", ""},
		{`not json`, "", ""},
		{``, "", ""},
	} {
		formula, shape := moleculeOf([]byte(tc.report))
		if formula != tc.formula || shape != tc.shape {
			t.Errorf("moleculeOf(%.40q) = %q, %q; want %q, %q", tc.report, formula, shape, tc.formula, tc.shape)
		}
	}
}

// molArchive is archive with a molecule in each report.
func molArchive() *result {
	r := archive()
	r.reports = []string{
		`{"mol":"O₂(SXe)H₃(CmDbPo)","traits":[{"id":"a::root","crit":2}]}`,
		`{"mol":"H₂(Db₂Os)","traits":[{"id":"b::fetch-exec","crit":5}]}`,
	}
	r.files[0]["report"], r.files[1]["report"] = sum(r.reports[0]), sum(r.reports[1])
	return r
}

// A feed row carries its molecule, and the shape filter finds it by any
// formula of that shape.
func TestFeedShape(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	r := molArchive()
	r.write(ctx, t, st)

	rows, err := st.Feed(ctx, &FeedQuery{Shape: "O(SXe)H(CmDbPo)", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || hex.EncodeToString(rows[0].SHA256) != sum("package bytes") ||
		rows[0].Mol != "O₂(SXe)H₃(CmDbPo)" || rows[0].Shape != "O(SXe)H(CmDbPo)" {
		t.Fatalf("rows %+v, want the package with its molecule", rows)
	}
	if rows, err = st.Feed(ctx, &FeedQuery{Shape: "O(C)", Limit: 10}); err != nil || len(rows) != 0 {
		t.Errorf("another shape: %d rows, %v; want none", len(rows), err)
	}

	// Writing the molecule must not cost the agreeing rescan its no-op: the
	// summary sameAs expects carries it too.
	if got := r.write(ctx, t, st); got.Verdicts != 0 {
		t.Errorf("the same result again wrote %d verdicts, want 0", got.Verdicts)
	}
}

// FillShapes gives a verdict stored before writers copied the molecule out
// its formula and shape, once, and leaves one whose report changed alone.
func TestFillShapes(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	molArchive().write(ctx, t, st)
	if _, err := st.pool.Exec(ctx, `UPDATE verdicts SET summary = summary - 'mol' - 'shape' WHERE scanner_id = $1`, atomscan); err != nil {
		t.Fatal(err)
	}

	last, filled, err := st.FillShapes(ctx, 0, 1)
	if err != nil || filled != 1 || last == 0 {
		t.Fatalf("first batch: last %d, filled %d, %v; want one filled", last, filled, err)
	}
	last, filled, err = st.FillShapes(ctx, last, 100)
	if err != nil || filled != 1 {
		t.Fatalf("second batch: filled %d, %v; want one", filled, err)
	}
	if next, filled, err := st.FillShapes(ctx, last, 100); err != nil || filled != 0 || next != last {
		t.Errorf("past the end: last %d, filled %d, %v; want %d, 0", next, filled, err, last)
	}
	if next, filled, err := st.FillShapes(ctx, 0, 100); err != nil || filled != 0 || next != 0 {
		t.Errorf("a second run: last %d, filled %d, %v; want nothing left", next, filled, err)
	}
	// The feed lists the package; its member has no scan of its own.
	rows, err := st.Feed(ctx, &FeedQuery{Shape: "O(SXe)H(CmDbPo)", Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].Mol != "O₂(SXe)H₃(CmDbPo)" {
		t.Errorf("after the fill, shape O(SXe)H(CmDbPo): %+v, %v", rows, err)
	}
}

// The shape filter walks verdicts_shape, not every verdict.
func TestFeedShapePlan(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	query, args := feedSQL(&FeedQuery{Shape: "O(C)", Limit: 10}, idRange{}, nil)
	tx, err := st.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // read-only EXPLAIN, never committed
	if _, err = tx.Exec(ctx, "SET LOCAL enable_seqscan = off"); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(ctx, "EXPLAIN "+query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan bytes.Buffer
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(&plan, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "verdicts_shape") {
		t.Fatalf("shape feed plan does not use verdicts_shape:\n%s", plan.String())
	}
}

// Upgrade gives verdicts made before 2026-12-14 the shape index, as
// schema.sql spells it, and finds it there the next time.
func TestUpgradeShapeIndex(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	index := func() (oid uint32, def string) {
		t.Helper()
		if err := st.pool.QueryRow(ctx, `SELECT indexrelid::oid, pg_get_indexdef(indexrelid) FROM pg_index
			WHERE indexrelid = 'verdicts_shape'::regclass AND indisvalid`).Scan(&oid, &def); err != nil {
			t.Fatal(err)
		}
		return oid, def
	}
	_, fresh := index()
	if _, err := st.pool.Exec(ctx, `DROP INDEX verdicts_shape`); err != nil {
		t.Fatal(err)
	}
	if err := st.Upgrade(ctx); err != nil {
		t.Fatal(err)
	}
	built, def := index()
	if def != fresh {
		t.Errorf("upgraded index %s, want %s", def, fresh)
	}
	if err := st.Upgrade(ctx); err != nil {
		t.Fatal(err)
	}
	if again, _ := index(); again != built {
		t.Error("a second upgrade rebuilt the index")
	}
}
