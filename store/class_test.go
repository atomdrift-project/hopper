package store

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestFeedDefaultFPRAndOverride(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	classOf := map[string]string{}
	for _, c := range []struct {
		name, reported string
		marker         *int
		policy         string
		label          string
	}{
		{"legacy cutoff", "suspicious", new(25), `{"level": 0}`, ""},
		{"legacy suspicious", "hostile", new(26), `{"level": 3000}`, ""},
		{"calibrated default", "benign", new(1000), `{"cutoff": 3000}`, ""},
		{"calibrated zero", "hostile", new(1), `{"cutoff": 0}`, ""},
		{"over model ceiling", "suspicious", new(501), `{"cutoff": 0}`, ""},
		{"wide marker", "benign", new(32767), `{"cutoff": 3000}`, ""},
		{"policy-assigned", "suspicious", new(1), `{"by":"floor","cutoff":3000}`, ""},
		{"unmeasured", "hostile", nil, `{"cutoff": 0}`, ""},
		{"reviewed", "benign", new(32767), `{"cutoff": 3000}`, "good"},
	} {
		put(ctx, t, st, &fixture{bytes: c.name, fileType: "npm", scanned: time.Hour, atomscan: c.reported, label: c.label, labelSource: map[bool]string{true: "triage"}[c.label != ""]})
		if _, err := st.pool.Exec(ctx, `UPDATE verdicts v SET fires_at = $2, summary = $3::jsonb
      FROM samples s WHERE s.id = v.sample_id AND s.sha256 = $1`, digestOf(c.name), c.marker, c.policy); err != nil {
			t.Fatal(err)
		}
		classOf[hexOf(digestOf(c.name))] = c.name
	}
	for _, tc := range []struct {
		fpr   *uint16
		class string
		want  []string
	}{
		{nil, "hostile", []string{"unmeasured", "calibrated default", "legacy cutoff"}},
		{nil, "suspicious", []string{"policy-assigned", "wide marker", "calibrated zero", "legacy suspicious"}},
		{nil, "benign", []string{"reviewed", "over model ceiling"}},
		{new(uint16(0)), "hostile", []string{"unmeasured"}},
		{new(uint16(0)), "suspicious", []string{"policy-assigned", "calibrated zero", "legacy suspicious", "legacy cutoff"}},
		{new(uint16(32767)), "hostile", []string{"unmeasured", "wide marker", "over model ceiling", "calibrated zero", "calibrated default", "legacy suspicious", "legacy cutoff"}},
	} {
		rows, err := st.Feed(ctx, &FeedQuery{FPR: tc.fpr, Classes: []string{tc.class}, Limit: 20})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, row := range rows {
			name := classOf[hexOf(row.SHA256)]
			got = append(got, name)
			if row.Reviewed == "" && row.Class != tc.class {
				t.Errorf("%s: displayed %q in %q feed", name, row.Class, tc.class)
			}
			if name == "wide marker" && (row.FiresAt == nil || *row.FiresAt != 32767) {
				t.Errorf("marker did not round trip: %v", row.FiresAt)
			}
			if name == "calibrated default" && (row.Cutoff == nil || *row.Cutoff != 3000) {
				t.Errorf("calibrated default cutoff = %v, want 3000", row.Cutoff)
			}
			if name == "legacy cutoff" && row.Cutoff != nil {
				t.Errorf("legacy cutoff = %v, want nil", row.Cutoff)
			}
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("FPR %v %s: got %v, want %v", tc.fpr, tc.class, got, tc.want)
		}
	}
}

func TestDefaultFPRReviewIgnoresActiveFlaggedBit(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	for _, name := range []string{"default-only", "override-only"} {
		class, fpr := "benign", 3000
		if name == "override-only" {
			class, fpr = "hostile", 0
		}
		put(ctx, t, st, &fixture{bytes: name, path: "pool/" + name, fileType: "npm", pkg: "pkg:npm/" + name, version: "1.0.0", scanned: time.Hour, created: 2 * time.Hour, atomscan: class})
		if _, err := st.pool.Exec(ctx, `UPDATE verdicts v SET fires_at = 1000, summary = $2::jsonb
      FROM samples s WHERE s.id = v.sample_id AND s.sha256 = $1`,
			digestOf(name), fmt.Sprintf(`{"cutoff":%d}`, fpr)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.Triage(ctx, "review-purl-72h", 10, nil, TriageFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !reflect.DeepEqual(got[0].SHA256, digestOf("default-only")) {
		t.Fatalf("review candidates = %+v, want default-only", got)
	}
}

func TestDefaultFPRRaiseUsesIndependentMemberDecision(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	judge(ctx, t, st, "promoted", "benign", 1000, nil, nil)
	judge(ctx, t, st, "relaxed", "hostile", 1000, nil, nil)
	judge(ctx, t, st, "archive", "benign", -1, []string{"promoted", "relaxed"}, nil)
	for i, name := range []string{"relaxed", "promoted"} {
		if _, err := st.pool.Exec(ctx, `UPDATE verdicts v SET fires_at = 1000, summary = $2::jsonb
      FROM samples s WHERE s.id = v.sample_id AND s.sha256 = $1`,
			digestOf(name), fmt.Sprintf(`{"cutoff":%d}`, 3000*i)); err != nil {
			t.Fatal(err)
		}
	}
	_, raised := raise(ctx, t, st, "archive")
	if len(raised.By) != 1 || !reflect.DeepEqual(raised.By[0].SHA256, digestOf("promoted")) {
		t.Fatalf("dependency raisers = %+v, want promoted", raised.By)
	}
	if raised.By[0].Cutoff == nil || *raised.By[0].Cutoff != 3000 {
		t.Fatalf("dependency raiser cutoff = %v, want 3000", raised.By[0].Cutoff)
	}
}

func TestUpgradeBuildsDefaultFPRIndexOverExistingVerdicts(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	def := func() string {
		var ddl string
		if err := st.pool.QueryRow(ctx, `SELECT pg_get_indexdef('verdicts_default_flagged'::regclass)`).Scan(&ddl); err != nil {
			t.Fatal(err)
		}
		return ddl
	}
	fresh := def()
	if _, err := st.pool.Exec(ctx, "DROP INDEX verdicts_default_flagged"); err != nil {
		t.Fatal(err)
	}
	judge(ctx, t, st, "legacy", "suspicious", 25, nil, nil)
	judge(ctx, t, st, "calibrated", "benign", 1000, nil, nil)
	if _, err := st.pool.Exec(ctx, `UPDATE verdicts v SET summary = '{"cutoff":3000}'
    FROM samples s WHERE s.id = v.sample_id AND s.sha256 = $1`, digestOf("calibrated")); err != nil {
		t.Fatal(err)
	}
	if err := st.Upgrade(ctx); err != nil {
		t.Fatal(err)
	}
	if got := def(); got != fresh {
		t.Fatalf("upgraded index %s differs from fresh %s", got, fresh)
	}
	query, args := feedSQL(&FeedQuery{Classes: []string{"hostile"}, Limit: 10}, idRange{}, nil)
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
	var plan strings.Builder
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
	if !strings.Contains(plan.String(), "verdicts_default_flagged") {
		t.Fatalf("default feed plan does not use the new index:\n%s", plan.String())
	}
}
