package store

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A lookup names a file ruled good by its identity alone, and gives any other
// ruling's reason after it.
func TestReason(t *testing.T) {
	for _, c := range []struct{ label, identity, description, want string }{
		{"good", "RegScale compliance CLI", "shell commands come only from its own config", "RegScale compliance CLI"},
		{"good", "", "signed vendor updater", "signed vendor updater"},
		{"bad", "evil 1.0.0 postinstall", "fetches and runs a second stage", "evil 1.0.0 postinstall: fetches and runs a second stage"},
		{"dual-use", "sqlmap", "automates SQL injection", "sqlmap: automates SQL injection"},
		{"good", "orphan identity", "", ""},
	} {
		if got := Reason(c.label, c.identity, c.description); got != c.want {
			t.Errorf("Reason(%q, %q, %q) = %q, want %q", c.label, c.identity, c.description, got, c.want)
		}
	}
}

func TestSentence(t *testing.T) {
	for _, c := range []struct{ identity, description, want string }{
		{
			"RegScale compliance CLI", "shell commands come only from its own config",
			"RegScale compliance CLI: shell commands come only from its own config",
		},
		{"", "dropper", "dropper"},
		{"orphan identity", "", ""},
	} {
		if got := Sentence(c.identity, c.description); got != c.want {
			t.Errorf("Sentence(%q, %q) = %q, want %q", c.identity, c.description, got, c.want)
		}
	}
}

// A file's description is the ruling's while the file keeps the label it
// had then, else the LLM's reading, in both the sample and the feed.
func TestDescription(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	for _, b := range []string{"vendor", "plain"} {
		judge(ctx, t, st, b, "hostile", 3, nil, nil)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO verdicts (sample_id, formed_at, outcome, class, scanner_id, ruleset, summary)
		SELECT id, now(), 'ok', 'benign', 4, 'r1', '{"reason": "legitimate vendor file"}' FROM samples WHERE sha256 = $1`,
		digestOf("vendor")); err != nil {
		t.Fatal(err)
	}
	var announced []Change
	st.OnChange(func(_ context.Context, changes []Change) { announced = append(announced, changes...) })
	described := func(b, wantBy, want string) {
		t.Helper()
		rec, err := st.BySHA256(ctx, digestOf(b))
		if err != nil {
			t.Fatal(err)
		}
		if wantRecord := map[string]string{DescribedByRuling: want}[wantBy]; rec.Description != wantRecord {
			t.Errorf("%s: record description %q, want %q", b, rec.Description, wantRecord)
		}
		s, err := st.Sample(ctx, digestOf(b))
		if err != nil {
			t.Fatal(err)
		}
		if s.DescribedBy != wantBy || s.Description != want {
			t.Errorf("%s: sample described by %q as %q, want %q as %q", b, s.DescribedBy, s.Description, wantBy, want)
		}
		rows, err := st.Feed(ctx, &FeedQuery{Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if bytes.Equal(r.SHA256, digestOf(b)) && (r.DescribedBy != wantBy || r.Description != want) {
				t.Errorf("%s: feed described by %q as %q, want %q as %q", b, r.DescribedBy, r.Description, wantBy, want)
			}
		}
	}
	described("vendor", DescribedByLLM, "legitimate vendor file")
	described("plain", "", "")

	if _, err := st.SetLabel(ctx, digestOf("vendor"), Relabel{Label: "bad", Source: "triage"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Describe(ctx, digestOf("vendor"), "", "dropper"); err != nil {
		t.Fatal(err)
	}
	if err := st.Describe(ctx, digestOf("plain"), "", "a test fixture"); err != nil {
		t.Fatal(err)
	}
	described("vendor", DescribedByRuling, "dropper")
	described("plain", DescribedByRuling, "a test fixture")

	// A description alone changes what a lookup serves, so it is announced
	// as a review's change, which beamline flushes ahead of rescans.
	announced = nil
	if err := st.Describe(ctx, digestOf("vendor"), "evil 1.0.0 postinstall", "dropper for a banking trojan"); err != nil {
		t.Fatal(err)
	}
	if len(announced) != 1 || announced[0].Why != "label" || !bytes.Equal(announced[0].SHA256, digestOf("vendor")) {
		t.Errorf("announced %+v, want one label change of vendor", announced)
	}
	described("vendor", DescribedByRuling, "dropper for a banking trojan")
	if s, err := st.Sample(ctx, digestOf("vendor")); err != nil || s.Identity != "evil 1.0.0 postinstall" {
		t.Errorf("sample identity %q, %v; want the ruling's", s.Identity, err)
	}
	if rec, err := st.BySHA256(ctx, digestOf("vendor")); err != nil || rec.Identity != "evil 1.0.0 postinstall" {
		t.Errorf("record identity %q, %v; want the ruling's", rec.Identity, err)
	}
	if rows, err := st.Feed(ctx, &FeedQuery{Limit: 10}); err != nil || !slices.ContainsFunc(rows, func(r FeedRow) bool {
		return r.Identity == "evil 1.0.0 postinstall"
	}) {
		t.Errorf("no feed row carries the ruling's identity, %v", err)
	}

	// A relabel by anything else makes the description stale.
	if _, err := st.SetLabel(ctx, digestOf("vendor"), Relabel{Label: "good", Source: "harvest"}); err != nil {
		t.Fatal(err)
	}
	described("vendor", DescribedByLLM, "legitimate vendor file")

	if err := st.Describe(ctx, digestOf("absent"), "", "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("describing a file hopper does not hold: %v, want ErrNotFound", err)
	}
	for _, text := range []string{"", strings.Repeat("x", MaxDescription+1)} {
		if err := st.Describe(ctx, digestOf("plain"), "", text); err == nil {
			t.Errorf("a %d-byte description was taken", len(text))
		}
	}
	if err := st.Describe(ctx, digestOf("plain"), strings.Repeat("x", MaxDescription+1), "fixture"); err == nil {
		t.Error("an over-long identity was taken")
	}
}

// Upgrade makes the descriptions table exactly as schema.sql spells it.
func TestUpgradeDescriptions(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	def := func() string {
		t.Helper()
		var d string
		if err := st.pool.QueryRow(ctx, `SELECT
			(SELECT string_agg(attname || ' ' || format_type(atttypid, atttypmod) || ' ' || attnotnull || ' ' ||
				coalesce(pg_get_expr(d.adbin, d.adrelid), ''), ', ' ORDER BY attnum)
			 FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
			 WHERE attrelid = 'descriptions'::regclass AND attnum > 0 AND NOT attisdropped) || '; ' ||
			(SELECT string_agg(pg_get_constraintdef(oid), ', ' ORDER BY contype, conname)
			 FROM pg_constraint WHERE conrelid = 'descriptions'::regclass)`).Scan(&d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	fresh := def()
	if _, err := st.pool.Exec(ctx, `DROP TABLE descriptions`); err != nil {
		t.Fatal(err)
	}
	if err := st.Upgrade(ctx); err != nil {
		t.Fatal(err)
	}
	if got := def(); got != fresh {
		t.Errorf("upgraded table:\n%s\nwant what schema.sql makes:\n%s", got, fresh)
	}
	// The table as 2026-12-17 first made it, before identity.
	if _, err := st.pool.Exec(ctx, `ALTER TABLE descriptions DROP COLUMN identity`); err != nil {
		t.Fatal(err)
	}
	if err := st.Upgrade(ctx); err != nil {
		t.Fatal(err)
	}
	if got := def(); got != fresh {
		t.Errorf("table given its identity:\n%s\nwant what schema.sql makes:\n%s", got, fresh)
	}
}
