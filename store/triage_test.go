package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// fixture is one file as the triage queues see it. Times are how long ago.
type fixture struct {
	bytes       string
	label       string
	labelSource string
	fileType    string
	pkg         string // a PURL without a version, or ""
	version     string
	provenance  string
	path        string        // where it is on disk; "" for none
	created     time.Duration // how long ago it arrived
	scanned     time.Duration // how long ago it was last scanned; 0 for never
	atomscan    string        // atomscan's class; "" for no verdict
	top         string        // atomscan's top findings, JSON
	floor       []int         // hostile and suspicious counts; nil for no floor row
	ml          string        // the model's class; "" for no ml row
	mlFires     int
	cutoff      int // atomscan's recorded model cutoff; 0 for none (the legacy 25)
	mlProb      float64
	llmReason   string
}

// put stores f. A scan is flagged as the writer would
// flag it.
func put(ctx context.Context, t *testing.T, st *Store, f *fixture) {
	t.Helper()
	now := time.Now()
	label := f.label
	if label == "" {
		label = "unknown"
	}
	var id int64
	if err := st.pool.QueryRow(ctx, `WITH n AS (
			INSERT INTO names (name) SELECT $6 WHERE $6 <> ''
			ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id)
		INSERT INTO samples (sha256, size_bytes, file_type, label, label_source, name_id, version, created_at, provenance)
		VALUES ($1, 100, nullif($2, ''), $3::label, nullif($4, ''), (SELECT id FROM n), $7, $5, nullif($8, '')::jsonb)
		RETURNING id`, digestOf(f.bytes), f.fileType, label, f.labelSource, now.Add(-f.created), f.pkg, f.version, f.provenance).
		Scan(&id); err != nil {
		t.Fatal(err)
	}
	verdict := func(scanner int16, class string, summary map[string]any) {
		t.Helper()
		fires := summary["fires_at"] // a column of its own, as the writer stores it
		delete(summary, "fires_at")
		if _, err := st.pool.Exec(ctx, `INSERT INTO verdicts (sample_id, scanner_id, outcome, class, fires_at, ruleset, formed_at, summary)
			VALUES ($1, $2, 'ok', $3::class, $6, 'r1', $4, $5)`, id, scanner, class, now.Add(-f.scanned), summary, fires); err != nil {
			t.Fatal(err)
		}
	}
	flagged := label == "bad"
	if f.atomscan != "" {
		summary := map[string]any{}
		if f.cutoff > 0 {
			summary["cutoff"] = f.cutoff
		}
		if f.top != "" {
			summary["top"] = jsonOf(t, f.top)
		}
		verdict(atomscan, f.atomscan, summary)
		flagged = flagged || f.atomscan != "benign"
	}
	if f.floor != nil {
		class := "suspicious"
		if f.floor[0] >= 1 || f.floor[1] >= 2 {
			class = "hostile"
		}
		verdict(jurors["floor"], class, map[string]any{"hostile": f.floor[0], "suspicious": f.floor[1]})
		flagged = true
	}
	if f.ml != "" {
		verdict(jurors["ml"], f.ml, map[string]any{"fires_at": f.mlFires, "prob": f.mlProb})
		flagged = flagged || f.ml != "benign"
	}
	if f.llmReason != "" {
		verdict(jurors["llm"], "hostile", map[string]any{"reason": f.llmReason})
	}
	if f.scanned > 0 {
		if _, err := st.pool.Exec(ctx, `INSERT INTO scans (sample_id, scanned_at, ruleset, flagged) VALUES ($1, $2, 'r1', $3)`,
			id, now.Add(-f.scanned), flagged); err != nil {
			t.Fatal(err)
		}
	}
	if f.path != "" {
		place(ctx, t, st, digestOf(f.bytes), f.path)
	}
}

func jsonOf(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func report(ctx context.Context, t *testing.T, st *Store, bytes, kind string, ago time.Duration) {
	t.Helper()
	if _, err := st.pool.Exec(ctx, `INSERT INTO reports (sample_id, report_type, content, created_at)
		SELECT id, $2, 'judgement=x', $3 FROM samples WHERE sha256 = $1`, digestOf(bytes), kind, time.Now().Add(-ago)); err != nil {
		t.Fatal(err)
	}
}

// queued returns the bytes of the files the queue hands out, in order.
func queued(ctx context.Context, t *testing.T, st *Store, queue string, names ...string) []string {
	t.Helper()
	got, err := st.Triage(ctx, queue, 50, nil, TriageFilter{})
	if err != nil {
		t.Fatal(err)
	}
	byDigest := map[string]string{}
	for _, n := range names {
		byDigest[hexOf(digestOf(n))] = n
	}
	out := []string{}
	for i := range got {
		out = append(out, byDigest[hexOf(got[i].SHA256)])
	}
	return out
}

// world stores the fixtures and returns their names, for queued.
func world(ctx context.Context, t *testing.T, st *Store, fs ...*fixture) []string {
	t.Helper()
	names := make([]string, len(fs))
	for i, f := range fs {
		if f.path == "" && f.created >= 0 {
			f.path = "pool/" + f.bytes
		}
		put(ctx, t, st, f)
		names[i] = f.bytes
	}
	return names
}

const hour = time.Hour

// base is an ordinary scanned file on disk: judged benign an hour ago,
// arrived three days ago.
func base(bytes, label string) *fixture {
	return &fixture{bytes: bytes, label: label, created: 72 * hour, scanned: hour, atomscan: "benign"}
}

func with(f *fixture, change func(*fixture)) *fixture {
	change(f)
	return f
}

func TestTriageWindowed(t *testing.T) {
	for _, tc := range []struct {
		queue string
		files []*fixture
		after func(context.Context, *testing.T, *Store)
		want  []string
	}{
		{
			queue: "bad",
			files: []*fixture{
				with(base("miss", "bad"), func(f *fixture) { f.floor = []int{0, 1} }),
				with(base("no floor", "bad"), func(f *fixture) { f.created = 96 * hour }),
				with(base("convicted", "bad"), func(f *fixture) { f.floor = []int{1, 0} }),
				with(base("two crit 4", "bad"), func(f *fixture) { f.floor = []int{0, 2} }),
				with(base("scanned yesterday", "bad"), func(f *fixture) { f.scanned = 25 * hour }),
				with(base("under a marker", "bad"), func(f *fixture) { f.labelSource = "marker" }),
				with(base("reported", "bad"), func(f *fixture) {}),
				with(base("good", "good"), func(f *fixture) { f.atomscan = "suspicious" }),
				// Rescanned today, but created past badCreated.
				with(base("created long ago", "bad"), func(f *fixture) { f.created = 31 * 24 * hour }),
			},
			after: func(ctx context.Context, t *testing.T, st *Store) {
				t.Helper()
				report(ctx, t, st, "reported", "bad", hour/2)
			},
			want: []string{"miss", "no floor"},
		},
		{
			queue: "unconvicted-hostile",
			files: []*fixture{
				with(base("good, crit 5", "good"), func(f *fixture) { f.floor = []int{1, 0}; f.created = 100 * hour }),
				with(base("unknown, crit 5", "unknown"), func(f *fixture) { f.floor = []int{1, 1} }),
				with(base("bad, crit 5", "bad"), func(f *fixture) { f.floor = []int{1, 0} }),
				with(base("two crit 4", "good"), func(f *fixture) { f.floor = []int{0, 2} }),
				with(base("scanned 13h ago", "good"), func(f *fixture) { f.floor = []int{1, 0}; f.scanned = 13 * hour }),
			},
			want: []string{"unknown, crit 5", "good, crit 5"},
		},
		{
			queue: "unconvicted-suspicious",
			files: []*fixture{
				with(base("two crit 4", "good"), func(f *fixture) { f.floor = []int{0, 2} }),
				with(base("crit 5", "good"), func(f *fixture) { f.floor = []int{1, 2} }),
				with(base("one crit 4", "good"), func(f *fixture) { f.floor = []int{0, 1} }),
			},
			want: []string{"two crit 4"},
		},
		{
			queue: "unconvicted-hostile-stale",
			files: []*fixture{
				with(base("newer scan", "good"), func(f *fixture) { f.floor = []int{1, 0}; f.scanned = 2 * hour }),
				with(base("older scan", "good"), func(f *fixture) { f.floor = []int{1, 0}; f.scanned = 11 * hour }),
			},
			want: []string{"older scan", "newer scan"},
		},
		{
			queue: "discord",
			files: []*fixture{
				with(base("rules hostile, model benign", "good"), func(f *fixture) { f.floor = []int{1, 0}; f.ml = "benign"; f.mlFires = -1 }),
				with(base("model hostile, rules silent", "bad"), func(f *fixture) { f.ml = "hostile"; f.created = 80 * hour }),
				with(base("both hostile", "bad"), func(f *fixture) { f.floor = []int{1, 0}; f.ml = "hostile" }),
				with(base("model hostile, one crit 4", "bad"), func(f *fixture) { f.floor = []int{0, 1}; f.ml = "hostile" }),
				with(base("model hostile, created long ago", "bad"), func(f *fixture) { f.ml = "hostile"; f.created = 31 * 24 * hour }),
			},
			want: []string{"rules hostile, model benign", "model hostile, rules silent"},
		},
		{
			queue: "fallout",
			files: []*fixture{
				// Past the describe queue's head start; the next is still inside it.
				with(base("unexplained", "unknown"), func(f *fixture) { f.atomscan = "hostile"; f.created = 24 * hour; f.scanned = 13 * hour }),
				with(base("unexplained, just scanned", "unknown"), func(f *fixture) { f.atomscan = "hostile"; f.created = 24 * hour }),
				with(base("explained but uncited", "unknown"), func(f *fixture) {
					f.atomscan = "hostile"
					f.created = 30 * hour
					f.llmReason = "Runs a dropper."
				}),
				with(base("created last week", "unknown"), func(f *fixture) { f.atomscan = "hostile"; f.created = 8 * 24 * hour }),
				with(base("four days old", "unknown"), func(f *fixture) { f.atomscan = "hostile"; f.created = 4 * 24 * hour }),
				with(base("model hostile only", "unknown"), func(f *fixture) { f.ml = "hostile"; f.created = 24 * hour }),
				with(base("retired", "unknown"), func(f *fixture) { f.atomscan = "hostile"; f.created = 24 * hour }),
				with(base("judged by review", "unknown"), func(f *fixture) { f.atomscan = "hostile"; f.created = 24 * hour }),
				with(base("judged by highest", "unknown"), func(f *fixture) { f.atomscan = "hostile"; f.created = 24 * hour }),
				with(base("inside an archive", "unknown"), func(f *fixture) { f.atomscan = "hostile"; f.created = 24 * hour }),
				base("holder", "unknown"),
			},
			after: func(ctx context.Context, t *testing.T, st *Store) {
				t.Helper()
				report(ctx, t, st, "retired", "fallout", 100*hour)
				report(ctx, t, st, "judged by review", "review-72h", 100*hour)
				report(ctx, t, st, "judged by highest", "highest", 100*hour)
				if _, err := st.pool.Exec(ctx, `INSERT INTO contents (parent_id, listed_at, child_ids, paths)
					SELECT h.id, now(), ARRAY[m.id], ARRAY['a'] FROM samples h, samples m WHERE h.sha256 = $1 AND m.sha256 = $2`,
					digestOf("holder"), digestOf("inside an archive")); err != nil {
					t.Fatal(err)
				}
			},
			want: []string{"unexplained", "explained but uncited"},
		},
		{
			queue: "review-purl-72h",
			files: []*fixture{
				with(base("fresh package", "unknown"), pkgAt(2*hour, "pkg:npm/fresh")),
				with(base("fresh good package", "good"), pkgAt(30*hour, "pkg:npm/good")),
				with(base("fresh bad package", "bad"), pkgAt(2*hour, "pkg:npm/bad")),
				with(base("suspicious package", "unknown"), func(f *fixture) { pkgAt(2*hour, "pkg:npm/susp")(f); f.atomscan = "suspicious" }),
				with(base("fresh loose", "unknown"), func(f *fixture) { f.atomscan = "hostile"; f.created = 2 * hour }),
				with(base("older package", "unknown"), pkgAt(5*24*hour, "pkg:npm/older")),
				with(base("judged by fallout", "unknown"), pkgAt(2*hour, "pkg:npm/judged")),
				with(base("judged by old name", "unknown"), pkgAt(2*hour, "pkg:npm/retired")),
			},
			after: func(ctx context.Context, t *testing.T, st *Store) {
				t.Helper()
				report(ctx, t, st, "judged by fallout", "fallout", 100*hour)
				report(ctx, t, st, "judged by old name", "review-72h", 100*hour)
			},
			want: []string{"fresh package", "fresh good package"},
		},
		{
			queue: "near-miss-24h",
			files: []*fixture{
				with(base("no level", "unknown"), pkgAt(2*hour, "pkg:npm/nolevel")),
				with(base("suspicious", "unknown"), func(f *fixture) { pkgAt(2*hour, "pkg:npm/susp")(f); f.atomscan = "suspicious" }),
				with(base("strict but unread", "unknown"), pkgAt(3*hour, "pkg:npm/unread")),
				with(base("strict and read", "unknown"), func(f *fixture) { pkgAt(4*hour, "pkg:npm/read")(f); f.llmReason = "steals tokens" }),
				with(base("loose but read", "unknown"), func(f *fixture) { pkgAt(5*hour, "pkg:npm/loose")(f); f.llmReason = "steals tokens" }),
				with(base("labelled bad", "bad"), pkgAt(2*hour, "pkg:npm/bad")),
				with(base("benign", "unknown"), func(f *fixture) { pkgAt(2*hour, "pkg:npm/benign")(f); f.atomscan = "benign" }),
				with(base("older package", "unknown"), pkgAt(30*hour, "pkg:npm/older")),
				with(base("loose file", "unknown"), func(f *fixture) { f.atomscan = "hostile"; f.created = 2 * hour }),
				with(base("judged by 72h", "unknown"), pkgAt(2*hour, "pkg:npm/judged")),
				with(base("judged by near-miss", "unknown"), pkgAt(2*hour, "pkg:npm/answered")),
			},
			after: func(ctx context.Context, t *testing.T, st *Store) {
				t.Helper()
				// Atomscan's level, which put leaves unset: 2 clears the
				// alone bar, 5 does not.
				for name, level := range map[string]int{"strict but unread": 2, "strict and read": 2, "loose but read": 5} {
					if _, err := st.pool.Exec(ctx, `UPDATE verdicts v SET fires_at = $2 FROM samples s
						WHERE s.id = v.sample_id AND s.sha256 = $1 AND v.scanner_id = 1`, digestOf(name), level); err != nil {
						t.Fatal(err)
					}
				}
				report(ctx, t, st, "judged by 72h", "review-purl-72h", 100*hour)
				report(ctx, t, st, "judged by near-miss", "near-miss-24h", 100*hour)
			},
			want: []string{"suspicious", "no level", "strict but unread", "loose but read"},
		},
	} {
		t.Run(tc.queue, func(t *testing.T) {
			st := open(t)
			ctx := t.Context()
			names := world(ctx, t, st, tc.files...)
			if tc.after != nil {
				tc.after(ctx, t, st)
			}
			if got := queued(ctx, t, st, tc.queue, names...); !slices.Equal(got, tc.want) {
				t.Errorf("%s handed out %q, want %q", tc.queue, got, tc.want)
			}
		})
	}
}

func TestTriagePopular(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	pop := func(bytes, pkg string, scanned time.Duration) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) {
			f.pkg, f.version, f.floor, f.scanned = pkg, bytes, []int{1, 0}, scanned
		})
	}
	names := world(ctx, t, st,
		pop("second most used", "pkg:npm/b", hour),
		pop("most used", "pkg:npm/a", hour),
		pop("not popular", "pkg:npm/z", hour),
		pop("scanned last week", "pkg:npm/a", 7*24*hour),
	)
	if _, err := st.pool.Exec(ctx, `INSERT INTO popular_packages (purl_base, ecosystem, rank, source)
		VALUES ('pkg:npm/a', 'npm', 1, 'test'), ('pkg:npm/b', 'npm', 2, 'test')`); err != nil {
		t.Fatal(err)
	}
	if got, want := queued(ctx, t, st, "popular", names...), []string{"most used", "second most used"}; !slices.Equal(got, want) {
		t.Errorf("popular %q, want %q", got, want)
	}
	if got, want := queued(ctx, t, st, "popular-tail", names...), []string{"scanned last week"}; !slices.Equal(got, want) {
		t.Errorf("popular-tail %q, want %q", got, want)
	}
}

func TestTriagePopularModelAndDependencies(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	release := func(bytes, pkg, atomscan string, floor []int) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) {
			f.pkg, f.version, f.atomscan, f.floor = pkg, "1", atomscan, floor
		})
	}
	names := world(ctx, t, st,
		release("model hostile", "pkg:npm/a", "hostile", []int{0, 0}),
		release("benign app", "pkg:npm/b", "benign", nil),
		release("old app", "pkg:npm/c", "benign", nil),
		release("bad dependency", "pkg:npm/dep", "hostile", nil),
		release("cleared dependency", "pkg:npm/cleared", "hostile", nil),
		release("benign dependency", "pkg:npm/fine", "benign", nil),
		release("stale app's dependency", "pkg:npm/stale", "hostile", nil),
		release("already reviewed", "pkg:npm/d", "hostile", nil),
	)
	for _, q := range []string{
		`INSERT INTO popular_packages (purl_base, ecosystem, rank, source) VALUES
			('pkg:npm/a', 'npm', 2, 't'), ('pkg:npm/b', 'npm', 1, 't'), ('pkg:npm/c', 'npm', 3, 't'), ('pkg:npm/d', 'npm', 4, 't')`,
		`UPDATE samples SET label = 'good' WHERE name_id = (SELECT id FROM names WHERE name = 'pkg:npm/cleared')`,
		`INSERT INTO refs (sample_id, name_id, version, kind)
			SELECT s.id, t.id, '1', 'dependency' FROM samples s JOIN names n ON n.id = s.name_id
			JOIN names t ON (n.name = 'pkg:npm/b' AND t.name IN ('pkg:npm/dep', 'pkg:npm/cleared', 'pkg:npm/fine'))
			             OR (n.name = 'pkg:npm/c' AND t.name = 'pkg:npm/stale')`,
		`UPDATE scans SET scanned_at = now() - interval '3 days'
			WHERE sample_id IN (SELECT s.id FROM samples s JOIN names n ON n.id = s.name_id WHERE n.name = 'pkg:npm/c')`,
		`INSERT INTO reports (sample_id, report_type, content, created_at)
			SELECT s.id, 'fallout', 'judged', now() - interval '30 days'
			FROM samples s JOIN names n ON n.id = s.name_id WHERE n.name = 'pkg:npm/d'`,
	} {
		if _, err := st.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	// The dependency takes the rank of the package that raises it.
	if got, want := queued(ctx, t, st, "popular", names...), []string{"bad dependency", "model hostile"}; !slices.Equal(got, want) {
		t.Errorf("popular %q, want %q", got, want)
	}
}

func TestTriageFPTrait(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	fp := func(bytes, trait string) *fixture {
		return with(base(bytes, "good"), func(f *fixture) {
			f.floor = []int{0, 1}
			f.top = fmt.Sprintf(`[{"id":%q,"crit":4}]`, trait)
		})
	}
	names := world(ctx, t, st, fp("x1", "a::overfires"), fp("x2", "a::overfires"), fp("y", "b::rare"),
		with(fp("bad x", "a::overfires"), func(f *fixture) { f.label = "bad" }))
	got := queued(ctx, t, st, "fp-trait", names...)
	slices.Sort(got)
	if want := []string{"x1", "x2"}; !slices.Equal(got, want) {
		t.Errorf("fp-trait %q, want %q: the files sharing the trait most good files fire", got, want)
	}
}

func TestTriageVersionDrift(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	release := func(bytes, pkg string, created time.Duration, floor []int) *fixture {
		return with(base(bytes, "good"), func(f *fixture) { f.pkg, f.version, f.created, f.floor = pkg, bytes, created, floor })
	}
	names := world(ctx, t, st,
		release("a 1.0", "pkg:npm/a", 5*24*hour, nil),
		release("a 1.1", "pkg:npm/a", 24*hour, []int{0, 1}),
		release("b 1.1", "pkg:npm/b", 24*hour, []int{1, 0}),
		release("c 1.0", "pkg:npm/c", 5*24*hour, []int{0, 1}),
		release("c 1.1", "pkg:npm/c", 24*hour, []int{1, 0}),
	)
	if got, want := queued(ctx, t, st, "version-drift", names...), []string{"a 1.1"}; !slices.Equal(got, want) {
		t.Errorf("version-drift %q, want %q: only a release with an earlier clean one", got, want)
	}
}

func TestTriageOutliers(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	model := func(bytes, label, fileType string, fires int, prob float64) *fixture {
		return with(base(bytes, label), func(f *fixture) {
			f.fileType, f.ml, f.mlFires, f.mlProb = fileType, "suspicious", fires, prob
		})
	}
	names := world(ctx, t, st,
		model("js 20", "good", "javascript", 20, 0.6),
		model("js 5", "good", "javascript", 5, 0.9),
		model("py 7", "good", "python", 7, 0.8),
		model("unlabelled", "unknown", "python", 1, 0.99),
		model("past the cutoff", "good", "python", 50, 0.99),
		with(model("too new", "good", "python", 1, 0.99), func(f *fixture) { f.created = hour }),
		model("reported", "good", "python", 2, 0.9),
		model("missing", "good", "python", 3, 0.9),
		model("bad sure", "bad", "javascript", 1, 0.95),
		model("bad unsure", "bad", "javascript", 2000, 0.2),
	)
	report(ctx, t, st, "reported", "highest", 200*24*hour)
	report(ctx, t, st, "missing", "missing", hour)
	if got, want := queued(ctx, t, st, "highest", names...), []string{"js 5", "py 7", "js 20"}; !slices.Equal(got, want) {
		t.Errorf("highest %q, want %q: good files inside their cutoff, the tightest per file type first, round by round", got, want)
	}
	if got, want := queued(ctx, t, st, "lowest", names...), []string{"bad unsure"}; !slices.Equal(got, want) {
		t.Errorf("lowest %q, want %q: a bad file the model is sure of is no miss", got, want)
	}
}

// discord ranks its disagreements like the outliers: a floor conviction the
// model ignores first, then the model-only files by the model's
// probability, one release per package before any second, round by round
// across file types. It and highest honour each other's reports.
func TestTriageDiscordRanking(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	modelOnly := func(bytes, pkg string, prob float64) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) {
			f.fileType, f.ml, f.mlFires, f.mlProb, f.pkg, f.version = "go_module", "hostile", 3, prob, pkg, bytes
		})
	}
	names := world(ctx, t, st,
		with(base("floor convicts", "unknown"), func(f *fixture) {
			f.fileType, f.floor, f.ml, f.mlFires, f.mlProb = "npm", []int{1, 0}, "benign", -1, 0.01
		}),
		modelOnly("a v1", "pkg:golang/a", 0.9),
		modelOnly("a v2", "pkg:golang/a", 0.8),
		modelOnly("a v3", "pkg:golang/a", 0.7),
		modelOnly("b v1", "pkg:golang/b", 0.6),
		modelOnly("ruled by highest", "pkg:golang/c", 0.95),
	)
	report(ctx, t, st, "ruled by highest", "highest", 200*24*hour)
	want := []string{"floor convicts", "a v1", "b v1", "a v2", "a v3"}
	if got := queued(ctx, t, st, "discord", names...); !slices.Equal(got, want) {
		t.Errorf("discord %q, want %q", got, want)
	}
	report(ctx, t, st, "a v1", "discord", 100*hour)
	if got := queued(ctx, t, st, "highest", names...); slices.Contains(got, "a v1") || slices.Contains(got, "ruled by highest") {
		t.Errorf("highest %q: a file discord or highest has ruled on is not asked again", got)
	}
}

// lowest asks only about the bad files a type's model misses: below 0.5 and
// in the type's bottom 5%, in a type the model scores at all. Working the
// bottom does not lower the cut, so the queue drains rather than promoting
// the next slice.
func TestTriageLowestBand(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	bad := func(bytes, fileType string, prob float64) *fixture {
		return with(base(bytes, "bad"), func(f *fixture) {
			f.fileType, f.ml, f.mlFires, f.mlProb = fileType, "benign", -1, prob
		})
	}
	var files []*fixture
	// npm: twenty files the model mostly convicts, and one it misses.
	for i := range 19 {
		files = append(files, bad(fmt.Sprintf("npm %d", i), "npm", 0.9+float64(i)/1000))
	}
	files = append(files, bad("npm missed", "npm", 0.01), bad("npm worked", "npm", 0.005))
	// pe: the bottom is still confident, so nothing is a miss.
	for i := range 20 {
		files = append(files, bad(fmt.Sprintf("pe %d", i), "pe", 0.85+float64(i)/100))
	}
	// c: the model does not read it; every file sits near zero.
	for i := range 20 {
		files = append(files, bad(fmt.Sprintf("c %d", i), "c", 0.0001))
	}
	names := world(ctx, t, st, files...)
	report(ctx, t, st, "npm worked", "lowest", 200*24*hour)
	if got, want := queued(ctx, t, st, "lowest", names...), []string{"npm missed"}; !slices.Equal(got, want) {
		t.Errorf("lowest %q, want %q", got, want)
	}
}

// Within a file type, every package's tightest release comes before any
// package's second: releases of one package are near-copies, so a pass that
// reaches more packages labels more of what the model gets wrong.
func TestTriageOutliersOnePackageAtATime(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	release := func(bytes, pkg string, fires int) *fixture {
		return with(base(bytes, "good"), func(f *fixture) {
			f.fileType, f.ml, f.mlFires, f.mlProb, f.pkg, f.version = "go_module", "hostile", fires, 0.9, pkg, bytes
		})
	}
	names := world(ctx, t, st,
		release("a v1", "pkg:golang/a", 1),
		release("a v2", "pkg:golang/a", 2),
		release("a v3", "pkg:golang/a", 3),
		release("b v1", "pkg:golang/b", 9),
		with(base("loose", "good"), func(f *fixture) { f.fileType, f.ml, f.mlFires, f.mlProb = "go_module", "hostile", 5, 0.9 }),
	)
	want := []string{"a v1", "loose", "b v1", "a v2", "a v3"}
	if got := queued(ctx, t, st, "highest", names...); !slices.Equal(got, want) {
		t.Errorf("highest %q, want %q: one release of each package, tightest first, before any second", got, want)
	}
}

// highest ranks by how far inside its own cutoff a file sits, not by raw
// fires_at, which means something only against the model that produced it.
func TestTriageHighestRanksByCutoff(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	file := func(bytes, label string, cutoff, fires int) *fixture {
		return with(base(bytes, label), func(f *fixture) {
			f.fileType, f.ml, f.mlFires, f.mlProb, f.cutoff = "go_module", "suspicious", fires, 0.5, cutoff
		})
	}
	names := world(ctx, t, st,
		file("legacy 5", "good", 0, 5),         // no cutoff: the legacy 25, so 0.2
		file("1500 at 600", "good", 1500, 600), // 0.4
		file("6000 at 3000", "good", 6000, 3000),
		file("1500 at 1000", "good", 1500, 1000), // 0.67, though 1000 < 3000
		file("500 at 600", "good", 500, 600),     // past its own cutoff
		file("legacy 30", "good", 0, 30),         // past the legacy 25
		file("unlabelled", "unknown", 6000, 100), // sets no threshold
	)
	want := []string{"legacy 5", "1500 at 600", "6000 at 3000", "1500 at 1000"}
	if got := queued(ctx, t, st, "highest", names...); !slices.Equal(got, want) {
		t.Errorf("highest %q, want %q: good files inside their cutoff, nearest the top of it first", got, want)
	}
}

func TestTriageAcquitSecondReview(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	acq := func(bytes string) *fixture {
		return with(base(bytes, "bad"), func(f *fixture) {
			f.floor, f.provenance, f.atomscan = []int{1, 1}, `{"registry":{}}`, "hostile"
		})
	}
	sec := func(bytes string) *fixture {
		return with(base(bytes, "good"), func(f *fixture) { f.scanned = 48 * hour })
	}
	names := world(ctx, t, st,
		acq("fetched, convicted"),
		with(acq("reported by a feed"), func(f *fixture) { f.provenance = `{"feed":{"source_id":"x"}}` }),
		with(acq("too new"), func(f *fixture) { f.created = 24 * hour }),
		acq("cited"),
		sec("trusted cite"), sec("two operators"), sec("one operator"),
		with(sec("just scanned"), func(f *fixture) { f.scanned = hour }),
		sec("answered"), sec("asked again"),
		with(base("under review", "unknown"), func(f *fixture) { f.path = "review/x" }),
		with(base("good under review", "good"), func(f *fixture) { f.path = "review/y" }),
		base("elsewhere", "unknown"),
	)
	now := time.Now()
	for _, s := range []struct {
		source, operator, bytes string
		ago                     time.Duration
	}{
		{"feedx", "opx", "cited", hour},
		{"bazaar", "bazaar", "trusted cite", hour},
		{"bazaar", "bazaar", "just scanned", hour},
		{"feedx", "opx", "two operators", hour},
		{"feedy", "opy", "two operators", hour},
		{"feedx", "opx", "one operator", hour},
		{"bazaar", "bazaar", "answered", 200 * hour},
		{"bazaar", "bazaar", "asked again", hour},
	} {
		if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject, operator, first_seen) VALUES ($1, $2, $3, $4)`,
			s.source, hexOf(digestOf(s.bytes)), s.operator, now.Add(-s.ago)); err != nil {
			t.Fatal(err)
		}
		// As the ledger's writer does once its claims commit.
		if err := st.Cite(ctx, []Claim{{Subject: hexOf(digestOf(s.bytes))}}); err != nil {
			t.Fatal(err)
		}
	}
	// Both reports are past the shared 72-hour cooldown; a trusted feed has
	// cited "asked again" since its report, and not "answered".
	report(ctx, t, st, "answered", "second", 100*hour)
	report(ctx, t, st, "asked again", "second", 100*hour)
	if got, want := queued(ctx, t, st, "acquit", names...), []string{"fetched, convicted"}; !slices.Equal(got, want) {
		t.Errorf("acquit %q, want %q", got, want)
	}
	got := queued(ctx, t, st, "second", names...)
	slices.Sort(got)
	if want := []string{"asked again", "trusted cite", "two operators"}; !slices.Equal(got, want) {
		t.Errorf("second %q, want %q", got, want)
	}
	if got, want := queued(ctx, t, st, "review", names...), []string{"under review"}; !slices.Equal(got, want) {
		t.Errorf("review %q, want %q", got, want)
	}
}

// Nothing but the review queue drains review/, so benign files stay in it,
// behind the riskier ones: atomscan's class first, then the floor's hostile
// and suspicious counts, then the model's probability.
func TestTriageReviewByRisk(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	under := func(bytes, class string, floor []int, prob float64) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) {
			f.path, f.atomscan, f.floor, f.ml, f.mlProb = "review/"+bytes, class, floor, "benign", prob
		})
	}
	names := world(ctx, t, st,
		under("benign", "benign", nil, 0.1),
		under("suspicious", "suspicious", []int{0, 2}, 0.3),
		under("hostile, one rule", "hostile", []int{1, 0}, 0.2),
		under("hostile, two rules", "hostile", []int{2, 0}, 0.2),
		under("hostile, one rule, surer model", "hostile", []int{1, 0}, 0.9),
	)
	want := []string{"hostile, two rules", "hostile, one rule, surer model", "hostile, one rule", "suspicious", "benign"}
	if got := queued(ctx, t, st, "review", names...); !slices.Equal(got, want) {
		t.Errorf("review %q, want %q", got, want)
	}
}

// A file only the tria.ge sandbox accuses waits behind every other claim,
// however new its own; another source's claim on the same file lifts it.
func TestTriageSightedSandboxLast(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	names := world(ctx, t, st, base("sandbox only", "unknown"), base("feed", "unknown"), base("sandbox and feed", "unknown"))
	now := time.Now()
	for _, c := range []struct {
		source, bytes string
		ago           time.Duration
	}{
		{"triage", "sandbox only", hour},
		{"urlhaus", "feed", 48 * hour},
		{"triage", "sandbox and feed", hour},
		{"urlhaus", "sandbox and feed", 24 * hour},
	} {
		if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject, operator, claim, first_seen) VALUES ($1, $2, $1, 'malicious', $3)`,
			c.source, hexOf(digestOf(c.bytes)), now.Add(-c.ago)); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"sandbox and feed", "feed", "sandbox only"}
	if got := queued(ctx, t, st, "sighted", names...); !slices.Equal(got, want) {
		t.Errorf("sighted %q, want %q", got, want)
	}
}

func TestTriageSighted(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	rel := func(bytes, label, pkg, version string) *fixture {
		return with(base(bytes, label), func(f *fixture) { f.pkg, f.version = pkg, version })
	}
	names := world(ctx, t, st,
		base("named by digest", "good"),
		base("bad, named", "bad"),
		rel("pkg 1.0", "unknown", "pkg:npm/p", "1.0"),
		rel("q 1.0", "good", "pkg:npm/q", "1.0"),
		rel("r 1.0", "good", "pkg:npm/r", "1.0"),
		base("answered", "good"),
		rel("a 1", "good", "pkg:npm/a", "1"), rel("a 2", "good", "pkg:npm/a", "2"),
		rel("a 3", "good", "pkg:npm/a", "3"), rel("a 4", "good", "pkg:npm/a", "4"),
		rel("b 1", "good", "pkg:npm/b", "1"),
	)
	now := time.Now()
	for i, s := range []struct{ subject, affected string }{
		{hexOf(digestOf("named by digest")), ""},
		{hexOf(digestOf("bad, named")), ""},
		{"pkg:npm/p", ""},
		{"pkg:npm/q", "2.0"},
		{hexOf(digestOf("answered")), ""},
	} {
		if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject, affected, first_seen) VALUES ('feed', $1, $2, $3)`,
			s.subject, s.affected, now.Add(-time.Duration(48+i)*hour)); err != nil {
			t.Fatal(err)
		}
	}
	// Pinned claims of the last day, oldest first: a's four releases, then b's.
	for i, s := range []struct{ subject, affected string }{
		{"pkg:npm/a", "1"}, {"pkg:npm/a", "2"}, {"pkg:npm/a", "3"}, {"pkg:npm/a", "4"}, {"pkg:npm/b", "1"}, {"pkg:npm/r", "1.0"},
	} {
		if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject, affected, first_seen) VALUES ('feed', $1, $2, $3)`,
			s.subject, s.affected, now.Add(-time.Duration(10-i)*hour)); err != nil {
			t.Fatal(err)
		}
	}
	report(ctx, t, st, "answered", "sighted", 200*24*hour)
	if got, want := queued(ctx, t, st, "sighted", names...), []string{"named by digest", "pkg 1.0"}; !slices.Equal(got, want) {
		t.Errorf("sighted %q, want %q", got, want)
	}
	if got, want := queued(ctx, t, st, "sighted-pinned", names...), []string{"a 1", "a 2", "a 3", "b 1", "r 1.0", "a 4"}; !slices.Equal(got, want) {
		t.Errorf("sighted-pinned %q, want %q: three of a package per round", got, want)
	}
}

// The sighted queue holds only claims first seen within sightedWindow, and
// only files atomscan does not already call hostile.
func TestTriageSightedWindowAndClass(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	in := func(bytes, class string) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) { f.atomscan = class })
	}
	names := world(ctx, t, st,
		in("recent benign", "benign"),
		in("recent suspicious", "suspicious"),
		in("recent hostile", "hostile"),
		in("stale benign", "benign"),
		in("fresh and stale claim", "benign"),
	)
	now := time.Now()
	for _, c := range []struct {
		bytes string
		ago   time.Duration
	}{
		{"recent benign", 6 * day},
		{"recent suspicious", 2 * hour},
		{"recent hostile", 2 * hour},
		{"stale benign", 8 * day},
		{"fresh and stale claim", 30 * day},
		{"fresh and stale claim", 3 * day},
	} {
		if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject, operator, claim, first_seen)
			VALUES ($3, $1, 'feed', 'malicious', $2)`,
			hexOf(digestOf(c.bytes)), now.Add(-c.ago), fmt.Sprintf("feed-%d", int64(c.ago/time.Minute))); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"recent suspicious", "fresh and stale claim", "recent benign"}
	if got := queued(ctx, t, st, "sighted", names...); !slices.Equal(got, want) {
		t.Errorf("sighted %q, want %q: nothing older than %s, nothing hostile", got, want, sightedWindow)
	}
}

// multi-sighted needs two distinct sources naming the exact version; the 72h
// head is split from the tail on the newest claim; hostile files, single
// sources, range claims and already-reviewed evidence stay out.
func TestTriageMultiSighted(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	rel := func(bytes, pkg, version, class string) *fixture {
		return with(base(bytes, "unknown"), func(f *fixture) { f.pkg, f.version, f.atomscan = pkg, version, class })
	}
	names := world(ctx, t, st,
		rel("fresh pair", "pkg:npm/a", "1", "benign"),
		rel("old pair", "pkg:npm/b", "1", "benign"),
		rel("one source twice", "pkg:npm/c", "1", "benign"),
		rel("range pair", "pkg:npm/d", "1", "benign"),
		rel("hostile pair", "pkg:npm/e", "1", "hostile"),
		rel("reviewed pair", "pkg:npm/f", "1", "benign"),
		rel("too old pair", "pkg:npm/g", "1", "benign"),
		rel("reopened pair", "pkg:npm/h", "1", "benign"),
		rel("other version", "pkg:npm/a", "2", "benign"),
	)
	now := time.Now()
	for _, c := range []struct {
		subject, source, affected string
		ago                       time.Duration
	}{
		{"pkg:npm/a", "x", "1", 10 * hour},
		{"pkg:npm/a", "y", "1", 40 * hour},
		{"pkg:npm/b", "x", "1", 5 * day},
		{"pkg:npm/b", "y", "1", 6 * day},
		{"pkg:npm/c", "x", "1", 2 * hour},
		{"pkg:npm/c", "x", "1,9", 3 * hour},
		{"pkg:npm/d", "x", "<2", 2 * hour},
		{"pkg:npm/d", "y", "", 3 * hour},
		{"pkg:npm/e", "x", "1", 2 * hour},
		{"pkg:npm/e", "y", "1", 3 * hour},
		{"pkg:npm/f", "x", "1", 20 * hour},
		{"pkg:npm/f", "y", "1", 21 * hour},
		{"pkg:npm/g", "x", "1", 40 * day},
		{"pkg:npm/g", "y", "1", 41 * day},
		{"pkg:npm/h", "x", "1", 50 * hour},
		{"pkg:npm/h", "y", "1", 51 * hour},
		{"pkg:npm/h", "z", "1", 4 * hour},
	} {
		if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject, affected, first_seen) VALUES ($1, $2, $3, $4)`,
			c.source, c.subject, c.affected, now.Add(-c.ago)); err != nil {
			t.Fatal(err)
		}
	}
	report(ctx, t, st, "reviewed pair", "sighted", 10*hour)
	report(ctx, t, st, "reopened pair", "multi-sighted", 30*hour)
	if got, want := queued(ctx, t, st, "multi-sighted-72h", names...), []string{"reopened pair", "fresh pair"}; !slices.Equal(got, want) {
		t.Errorf("multi-sighted-72h %q, want %q", got, want)
	}
	if got, want := queued(ctx, t, st, "multi-sighted", names...), []string{"old pair"}; !slices.Equal(got, want) {
		t.Errorf("multi-sighted %q, want %q", got, want)
	}
}

// scan writes a floor row only when the floor overrides the model, so a file
// the model already calls hostile has its crit 5 findings in atomscan's top and
// no floor row. Every queue that asks whether the rules found something reads
// the findings, so it must not mistake that file for one the rules missed.
func TestTriageFindingsWithoutFloorRow(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	const crit5 = `[{"id":"a","crit":5},{"id":"b","crit":5}]`
	const crit4 = `[{"id":"c","crit":4}]`
	hostile := func(bytes, label, top string) *fixture {
		return with(base(bytes, label), func(f *fixture) {
			f.atomscan, f.ml, f.mlFires, f.mlProb, f.top = "hostile", "hostile", 5, 0.99, top
		})
	}
	names := world(ctx, t, st,
		hostile("agreed bad", "bad", crit5),         // convicted by findings and model: no trait to write
		hostile("silent bad", "bad", ""),            // nothing in the findings: a real miss
		hostile("crit4 bad", "bad", crit4),          // one suspicious finding is still a miss
		hostile("agreed unknown", "unknown", crit5), // rules and model agree, nobody convicted
		hostile("silent unknown", "unknown", ""),    // model only
	)
	if got, want := queued(ctx, t, st, "bad", names...), []string{"crit4 bad", "silent bad"}; !sameSet(got, want) {
		t.Errorf("bad %q, want %q: a file whose findings convict is not a trait miss", got, want)
	}
	if got, want := queued(ctx, t, st, "discord", names...), []string{"silent bad", "silent unknown"}; !sameSet(got, want) {
		t.Errorf("discord %q, want %q: the model agreeing with the findings is not a disagreement", got, want)
	}
	for _, queue := range []string{"unconvicted-hostile"} {
		if got := queued(ctx, t, st, queue, names...); !slices.Equal(got, []string{"agreed unknown"}) {
			t.Errorf("%s %q, want the unlabelled file the findings convict", queue, got)
		}
	}
}

// sameSet reports whether a and b hold the same names, in any order.
func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// The unconvicted-hostile pair is capped at unconvictedCap, best first: the
// depth is the selection counted with the page size lifted, so only the cap
// keeps it under a thousand.
func TestTriageUnconvictedHostileCap(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	const top = `[{"id":"a","crit":5}]`
	fs := make([]*fixture, 0, unconvictedCap+5)
	for i := range unconvictedCap + 5 {
		fs = append(fs, with(base(fmt.Sprintf("f%04d", i), "unknown"), func(f *fixture) {
			f.atomscan, f.top, f.created = "hostile", top, time.Duration(72+i)*time.Minute
		}))
	}
	world(ctx, t, st, fs...)
	for _, queue := range []string{"unconvicted-hostile", "unconvicted-hostile-stale"} {
		depth, capped, err := st.TriageDepth(ctx, queue)
		if err != nil {
			t.Fatal(err)
		}
		if depth != unconvictedCap || capped {
			t.Errorf("%s depth %d (capped %v), want %d", queue, depth, capped, unconvictedCap)
		}
	}
}

func TestTriageConfusshion(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	names := world(ctx, t, st,
		base("older", "unknown"),
		base("newer", "bad"),
		base("tiny", "unknown"),
		base("at the floor", "unknown"),
		base("reviewed", "unknown"),
		base("went missing", "unknown"),
		base("missing again", "unknown"),
		with(base("ruled", "good"), func(f *fixture) { f.labelSource = "cyclotron:bad" }),
		base("another feed", "unknown"),
	)
	if _, err := st.pool.Exec(ctx, `UPDATE locations SET feed = 'confusshion' WHERE path <> 'pool/another feed'`); err != nil {
		t.Fatal(err)
	}
	for name, size := range map[string]int{"tiny": 31, "at the floor": 32} {
		if _, err := st.pool.Exec(ctx, `UPDATE samples SET size_bytes = $2 WHERE sha256 = $1`, digestOf(name), size); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := st.FileFacets(ctx, 0, 100); err != nil {
		t.Fatal(err)
	}
	report(ctx, t, st, "reviewed", "bad", 200*hour)
	report(ctx, t, st, "went missing", "missing", 100*hour)
	report(ctx, t, st, "missing again", "missing", hour)

	want := []string{"went missing", "at the floor", "newer", "older"}
	if got := queued(ctx, t, st, "confusshion", names...); !slices.Equal(got, want) {
		t.Errorf("confusshion handed out %q, want %q", got, want)
	}
	report(ctx, t, st, "newer", "confusshion", 0)
	want = []string{"went missing", "at the floor", "older"}
	if got := queued(ctx, t, st, "confusshion", names...); !slices.Equal(got, want) {
		t.Errorf("after a review, confusshion handed out %q, want %q", got, want)
	}
}

// The sighted-pinned wait measures the files the queue would hand out, from
// when both the claim and the bytes were here, and nothing else.
func TestSightedPinnedWait(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	wait := func(want time.Duration, why string) {
		t.Helper()
		got, err := st.sightedPinnedWait(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got < want-time.Minute || got > want+time.Minute {
			t.Errorf("wait %v, want %v: %s", got, want, why)
		}
	}
	wait(0, "an empty queue waits for nothing")

	rel := func(bytes, pkg string, change func(*fixture)) *fixture {
		return with(base(bytes, "good"), func(f *fixture) {
			f.pkg, f.version = pkg, "1"
			change(f)
		})
	}
	world(ctx, t, st,
		rel("claimed after arrival", "pkg:npm/a", func(*fixture) {}),
		rel("arrived after claim", "pkg:npm/b", func(f *fixture) { f.created = 2 * hour }),
		rel("old claim", "pkg:npm/c", func(*fixture) {}),
		rel("whole package", "pkg:npm/d", func(*fixture) {}),
		rel("never scanned", "pkg:npm/e", func(f *fixture) { f.scanned, f.atomscan = 0, "" }),
		rel("reviewed", "pkg:npm/f", func(*fixture) {}),
	)
	now := time.Now()
	for _, s := range []struct {
		subject, affected string
		ago               time.Duration
	}{
		{"pkg:npm/a", "1", 5 * hour},
		{"pkg:npm/b", "1", 10 * hour},
		{"pkg:npm/c", "1", 30 * hour},
		{"pkg:npm/d", "", 20 * hour},
		{"pkg:npm/e", "1", 20 * hour},
		{"pkg:npm/f", "1", 20 * hour},
	} {
		if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject, affected, first_seen) VALUES ('feed', $1, $2, $3)`,
			s.subject, s.affected, now.Add(-s.ago)); err != nil {
			t.Fatal(err)
		}
	}
	report(ctx, t, st, "reviewed", "sighted-pinned", 30*time.Minute)
	wait(5*hour, "the claim came after the bytes; older, whole-package, unscanned and reviewed files do not count")

	report(ctx, t, st, "claimed after arrival", "sighted-pinned", 0)
	wait(2*hour, "the bytes came after the claim")
}

// The stall counts from the last finished review, so a deep queue that keeps
// completing reviews reads near zero however old its oldest file is.
func TestSightedPinnedStall(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	stall := func(want time.Duration, why string) {
		t.Helper()
		got, err := st.sightedPinnedStall(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got < want-time.Minute || got > want+time.Minute {
			t.Errorf("stall %v, want %v: %s", got, want, why)
		}
	}
	stall(0, "an empty queue is not stalled")

	rel := func(bytes, pkg string) *fixture {
		return with(base(bytes, "good"), func(f *fixture) { f.pkg, f.version = pkg, "1" })
	}
	world(ctx, t, st, rel("old", "pkg:npm/a"), rel("done", "pkg:npm/b"), rel("done too", "pkg:npm/c"))
	now := time.Now()
	for _, s := range []struct{ subject string }{{"pkg:npm/a"}, {"pkg:npm/b"}, {"pkg:npm/c"}} {
		if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject, affected, first_seen) VALUES ('feed', $1, '1', $2)`,
			s.subject, now.Add(-8*hour)); err != nil {
			t.Fatal(err)
		}
	}
	stall(8*hour, "claimed 8h ago and nothing has finished since")

	report(ctx, t, st, "done", "sighted-pinned", 5*hour)
	stall(5*hour, "the last review finished 5h ago")

	report(ctx, t, st, "done too", "sighted", 10*time.Minute)
	stall(10*time.Minute, "a sighted report counts, and the old file's 8h wait does not")
}

func TestTriageGauntlet(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	names := world(ctx, t, st, base("good, detected", "good"), base("bad, passed", "bad"), base("fixed since", "good"),
		base("withdrawn", "good"), base("reviewed", "good"), base("fresh miss", "bad"))
	runs := []struct {
		id, at string
		rows   [][3]string // sha bytes, expected label, status
	}{
		{"run1", "2026-11-01T00:00:00Z", [][3]string{
			{"good, detected", "good", "detected"},
			{"fixed since", "good", "detected"},
			{"withdrawn", "good", "detected"},
			{"reviewed", "good", "detected"},
		}},
		{"run2", "2026-11-02T00:00:00Z", [][3]string{{"bad, passed", "bad", "benign"}, {"fixed since", "good", "benign"}}},
		// Inside gauntletWindow: gauntlet-72h's, not gauntlet's.
		{"run3", time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z"), [][3]string{{"fresh miss", "bad", "benign"}}},
	}
	for _, r := range runs {
		if _, err := st.pool.Exec(ctx, `INSERT INTO gauntlet_runs VALUES ($1, 'gauntlet', $2, 'test', 'd', '{"rules":{"ascan":{"version":"r9"}}}')`,
			r.id, r.at); err != nil {
			t.Fatal(err)
		}
		for _, row := range r.rows {
			sha := hexOf(digestOf(row[0]))
			if _, err := st.pool.Exec(ctx, `INSERT INTO gauntlet_samples VALUES ($1, $2, $3, true, '{}');
				`, r.id, sha, row[1]); err != nil {
				t.Fatal(err)
			}
			if _, err := st.pool.Exec(ctx, `INSERT INTO gauntlet_results VALUES ($1, $2, 'ascan', $3, $4, '{}')`,
				r.id, sha, row[2], r.id+"/"+sha); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO gauntlet_withdrawals VALUES ('run1', $1)`, hexOf(digestOf("withdrawn"))); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO reports (sample_id, report_type, content, evidence_key)
		SELECT id, 'gauntlet', 'x', 'run1/' || encode(sha256, 'hex') FROM samples WHERE sha256 = $1`, digestOf("reviewed")); err != nil {
		t.Fatal(err)
	}
	// Newest observation first: run2's miss before run1's false positive.
	if got, want := queued(ctx, t, st, "gauntlet", names...), []string{"bad, passed", "good, detected"}; !slices.Equal(got, want) {
		t.Errorf("gauntlet %q, want %q", got, want)
	}
	if got, want := queued(ctx, t, st, "gauntlet-72h", names...), []string{"fresh miss"}; !slices.Equal(got, want) {
		t.Errorf("gauntlet-72h %q, want %q", got, want)
	}
	if depth, _, err := st.TriageDepth(ctx, "gauntlet-72h"); err != nil || depth != 1 {
		t.Errorf("gauntlet-72h depth %d, %v; want 1", depth, err)
	}
	got, err := st.Triage(ctx, "gauntlet", 1, nil, TriageFilter{})
	if err != nil || len(got) != 1 || got[0].Gauntlet == nil || got[0].Gauntlet.Key != "run2/"+hexOf(digestOf("bad, passed")) ||
		got[0].Gauntlet.Expected != "bad" || string(got[0].Gauntlet.Metadata) == "" {
		t.Errorf("first gauntlet candidate %+v, %v: want the newest run's evidence with it", got, err)
	}
}

// A miss under any of the three atomscan feed configurations queues the
// file, once however many arms missed it, and a review under any of the keys
// drains it.
func TestTriageGauntletArms(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	names := world(ctx, t, st, base("only supporter", "bad"), base("only zero-day", "good"), base("two arms", "bad"),
		base("all pass", "bad"), base("other engine", "bad"), base("drained by zero-day", "bad"), base("superseded", "bad"))
	at := time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	insert := func(id, sha, label string, results [][2]string) {
		t.Helper()
		hash := hexOf(digestOf(sha))
		if _, err := st.pool.Exec(ctx, `INSERT INTO gauntlet_samples VALUES ($1, $2, $3, true, '{}')`, id, hash, label); err != nil {
			t.Fatal(err)
		}
		for _, r := range results {
			if _, err := st.pool.Exec(ctx, `INSERT INTO gauntlet_results VALUES ($1, $2, $3, $4, $5, '{}')`,
				id, hash, r[0], r[1], id+"/"+r[0]+"/"+hash); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO gauntlet_runs VALUES ('old', 'gauntlet', '2026-11-01T00:00:00Z', 'test', 'd', '{}'),
		('new', 'gauntlet', $1, 'test', 'd2', '{"rules":{"ascan-supporter":{"version":"s1"}}}')`, at); err != nil {
		t.Fatal(err)
	}
	insert("new", "only supporter", "bad", [][2]string{{"ascan", "detected"}, {"ascan-supporter", "benign"}, {"ascan-zero-day", "detected"}})
	insert("new", "only zero-day", "good", [][2]string{{"ascan", "benign"}, {"ascan-supporter", "benign"}, {"ascan-zero-day", "detected"}})
	insert("new", "two arms", "bad", [][2]string{{"ascan", "benign"}, {"ascan-supporter", "benign"}, {"ascan-zero-day", "detected"}})
	insert("new", "all pass", "bad", [][2]string{{"ascan", "detected"}, {"ascan-supporter", "detected"}, {"ascan-zero-day", "detected"}})
	insert("new", "other engine", "bad", [][2]string{{"malcontent", "benign"}})
	insert("new", "drained by zero-day", "bad", [][2]string{{"ascan", "benign"}, {"ascan-zero-day", "benign"}})
	insert("old", "superseded", "bad", [][2]string{{"ascan-zero-day", "benign"}})
	insert("new", "superseded", "bad", [][2]string{{"ascan-zero-day", "detected"}})
	if _, err := st.pool.Exec(ctx, `INSERT INTO reports (sample_id, report_type, content, evidence_key)
		SELECT id, 'gauntlet', 'x', 'new/ascan-zero-day/' || encode(sha256, 'hex') FROM samples WHERE sha256 = $1`, digestOf("drained by zero-day")); err != nil {
		t.Fatal(err)
	}
	got := queued(ctx, t, st, "gauntlet-72h", names...)
	slices.Sort(got)
	if want := []string{"only supporter", "only zero-day", "two arms"}; !slices.Equal(got, want) {
		t.Errorf("gauntlet-72h %q, want %q", got, want)
	}
	picks, err := st.Triage(ctx, "gauntlet-72h", 10, nil, TriageFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range picks {
		if c.Gauntlet == nil || !strings.Contains(c.Gauntlet.Key, "/"+c.Gauntlet.Scanner+"/") {
			t.Errorf("pick %+v: the key must be the picked arm's", c.Gauntlet)
		}
		if hexOf(c.SHA256) == hexOf(digestOf("two arms")) && c.Gauntlet.Scanner != "ascan" {
			t.Errorf("two arms missed it; the miss is attributed to %q, not ascan", c.Gauntlet.Scanner)
		}
	}
	for _, r := range picks {
		if err := st.FileReport(ctx, TriageReport{Type: "gauntlet", SHA256: r.SHA256, EvidenceKey: r.Gauntlet.Key}); err != nil {
			t.Errorf("filing under the picked key: %v", err)
		}
	}
	if left := queued(ctx, t, st, "gauntlet-72h", names...); len(left) != 0 {
		t.Errorf("after review %q, want none", left)
	}
}

func TestTriageCandidatesAndDepth(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	f := with(base("miss", "bad"), func(f *fixture) {
		f.pkg, f.version, f.fileType, f.top = "pkg:npm/m", "1.0", "npm", `[{"id":"a::x","crit":4}]`
	})
	world(ctx, t, st, f)
	if _, err := st.pool.Exec(ctx, `UPDATE locations SET feed = 'bazaar'`); err != nil {
		t.Fatal(err)
	}
	got, err := st.Triage(ctx, "bad", 10, nil, TriageFilter{})
	if err != nil || len(got) != 1 {
		t.Fatalf("%+v, %v", got, err)
	}
	c := got[0]
	if c.Path != "pool/miss" || c.Feed != "bazaar" || c.Label != "bad" || c.Name != "pkg:npm/m" || c.Version != "1.0" ||
		c.FileType != "npm" || c.ScannedAt.IsZero() || len(c.Top) != 1 || c.Top[0].ID != "a::x" {
		t.Errorf("candidate %+v", c)
	}
	if got, err := st.Triage(ctx, "bad", 10, [][]byte{digestOf("miss")}, TriageFilter{}); err != nil || len(got) != 0 {
		t.Errorf("%+v, %v: want the excluded file left out", got, err)
	}
	if depth, capped, err := st.TriageDepth(ctx, "bad"); err != nil || depth != 1 || capped {
		t.Errorf("depth %d (capped %v), %v; want 1", depth, capped, err)
	}
	if got, err := st.Triage(ctx, "bad", 10, nil, TriageFilter{Types: []string{"pe", "npm"}}); err != nil || len(got) != 1 {
		t.Errorf("%+v, %v: want the npm file among the types asked for", got, err)
	}
	if got, err := st.Triage(ctx, "bad", 10, nil, TriageFilter{Types: []string{"pe"}}); err != nil || len(got) != 0 {
		t.Errorf("%+v, %v: want a file of another type left out", got, err)
	}
	if got, err := st.Triage(ctx, "bad", 10, nil, TriageFilter{Popular: true}); err != nil || len(got) != 0 {
		t.Errorf("%+v, %v: want a file of an unranked package left out", got, err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO popular_packages (purl_base, ecosystem, rank, source)
		VALUES ('pkg:npm/m', 'npm', 1, 'test')`); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Triage(ctx, "bad", 10, nil, TriageFilter{Types: []string{"npm"}, Popular: true}); err != nil || len(got) != 1 {
		t.Errorf("%+v, %v: want the file of a popular package", got, err)
	}
	// Each queue numbers its own parameters; the filter must bind in every one.
	for _, q := range TriageQueueNames() {
		if _, err := st.Triage(ctx, q, 10, nil, TriageFilter{Types: []string{"npm"}, Popular: true}); err != nil {
			t.Errorf("%s with filter: %v", q, err)
		}
	}
	if _, err := st.sightedPinnedWait(ctx); err != nil {
		t.Errorf("sighted-pinned wait: %v", err)
	}
	if _, err := st.sightedPinnedStall(ctx); err != nil {
		t.Errorf("sighted-pinned stall: %v", err)
	}
	if _, err := st.Triage(ctx, "no-such-queue", 1, nil, TriageFilter{}); err == nil {
		t.Error("an unknown queue was accepted")
	}
	// The legacy registry's 24 queues, less bad-shared and stranded (PLAN.md),
	// plus confusshion, leverage, oof-fp, appeal and multi-sighted(-72h), with
	// review-72h and review-30d now the one review-purl-72h.
	if n := len(TriageQueueNames()); n != 27 {
		t.Errorf("%d queues, want 27", n)
	}
}

// A citation is marked when either the claim or the file arrives, is kept
// when the claim goes, and is put right by Recite; a scan's flag follows its
// verdicts and its label.
func TestCitedAndFlagged(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	cited := func(bytes string) bool {
		t.Helper()
		var c bool
		if err := st.pool.QueryRow(ctx, `SELECT cited FROM samples WHERE sha256 = $1`, digestOf(bytes)).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	ingest(ctx, t, st, QueueNew, Arrival{SHA256: digestOf("lib 1.0"), Size: 100, Path: "pool/lib", Name: "pkg:npm/lib", Version: "1.0"})
	sight(ctx, t, st, "feed-a", "pkg:npm/lib", "")
	sight(ctx, t, st, "feed-b", hexOf(digestOf("lib 1.0")), "")
	if !cited("lib 1.0") {
		t.Fatal("a sighted release is not cited")
	}
	if _, err := st.pool.Exec(ctx, `DELETE FROM sightings WHERE source = 'feed-a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `DELETE FROM sightings WHERE source = 'feed-b'`); err != nil {
		t.Fatal(err)
	}
	if !cited("lib 1.0") {
		t.Error("a withdrawn claim uncited a file: the mark is only set")
	}
	if marked, cleared, err := st.Recite(ctx); err != nil || marked != 0 || cleared != 1 {
		t.Errorf("recite: marked %d, cleared %d, %v; want the file nothing names cleared", marked, cleared, err)
	}
	if cited("lib 1.0") {
		t.Error("a file nothing names is still cited after Recite")
	}

	sight(ctx, t, st, "feed-c", hexOf(digestOf("late")), "")
	ingest(ctx, t, st, QueueNew, Arrival{SHA256: digestOf("late"), Size: 100, Path: "pool/late"})
	if !cited("late") {
		t.Error("a file that arrives already named is not cited")
	}

	flagged := func(bytes string) bool {
		t.Helper()
		var f bool
		if err := st.pool.QueryRow(ctx, `SELECT sc.flagged FROM scans sc JOIN samples s ON s.id = sc.sample_id WHERE s.sha256 = $1`,
			digestOf(bytes)).Scan(&f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	r := archive()
	r.write(ctx, t, st)
	if !flagged("package bytes") {
		t.Error("a hostile scan is not flagged")
	}
	judge(ctx, t, st, "clean", "benign", -1, nil, nil)
	if flagged("clean") {
		t.Error("a benign scan is flagged")
	}
	ingest(ctx, t, st, QueueNew, Arrival{SHA256: digestOf("clean"), Size: 100, Path: "bad/clean", Label: "bad", LabelSource: "pool"})
	if !flagged("clean") {
		t.Error("a file labelled bad after its scan is not flagged for triage")
	}
}

func TestFileReport(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	world(ctx, t, st, with(base("miss", "bad"), func(f *fixture) { f.floor = []int{0, 1} }))
	if err := st.FileReport(ctx, TriageReport{SHA256: digestOf("miss"), Type: "bad", Content: "judgement=wrote traits"}); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Triage(ctx, "bad", 10, nil, TriageFilter{}); err != nil || len(got) != 0 {
		t.Errorf("%+v, %v: a reported file is parked", got, err)
	}
	if err := st.FileReport(ctx, TriageReport{SHA256: digestOf("never seen"), Type: "bad"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("report on an unknown file: %v, want ErrNotFound", err)
	}
	gauntlet := TriageReport{SHA256: digestOf("miss"), Type: "gauntlet", EvidenceKey: "run1/x"}
	if err := st.FileReport(ctx, gauntlet); !errors.Is(err, ErrGauntletEvidence) {
		t.Errorf("review of evidence no run holds: %v, want ErrGauntletEvidence", err)
	}
	sha := hexOf(digestOf("miss"))
	for _, q := range []string{
		`INSERT INTO gauntlet_runs VALUES ('run1', 'g', '2026-11-01T00:00:00Z', 's', 'd', '{}')`,
		`INSERT INTO gauntlet_samples VALUES ('run1', '` + sha + `', 'bad', true, '{}')`,
		`INSERT INTO gauntlet_results VALUES ('run1', '` + sha + `', 'ascan', 'benign', 'run1/x', '{}')`,
	} {
		if _, err := st.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := st.FileReport(ctx, gauntlet); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM reports WHERE report_type = 'gauntlet'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d gauntlet reviews, %v; want the repeat to record nothing", n, err)
	}
}

// SightedWait is the investigation-wait gauge behind a page. It must measure
// what sighted-pinned offers and nothing else: a queue row at the sighted
// priority that no exact-version claim of the last day names (a digest claim,
// a whole-package claim, a file whose retries ran out) once pinned the gauge
// at days and paged for work the queue could not do.
func TestHealthSightedWait(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	rel := func(bytes, pkg, version string) *fixture {
		return with(base(bytes, "good"), func(f *fixture) { f.pkg, f.version = pkg, version })
	}
	world(ctx, t, st, base("digest named", "good"), rel("whole 1.0", "pkg:npm/w", "1.0"), rel("pinned 1.0", "pkg:npm/p", "1.0"))
	wait := func() time.Duration {
		t.Helper()
		h, err := st.Health(ctx, time.Now().Add(-time.Hour), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return h.SightedWait
	}
	sight := func(subject, affected string, age time.Duration) {
		t.Helper()
		if _, err := st.pool.Exec(ctx, `INSERT INTO sightings (source, subject, affected, first_seen) VALUES ('feed', $1, $2, $3)`,
			subject, affected, time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	// Claims that are not exact-version claims of the last day, and a queue
	// row at the sighted priority with its retries spent and days of age.
	sight(hexOf(digestOf("digest named")), "", 6*hour)
	sight("pkg:npm/w", "", 6*hour)
	if _, err := st.pool.Exec(ctx, `UPDATE queue SET priority = $1, queued_at = now() - interval '5 days', attempts = 8
		WHERE sample_id IN (SELECT id FROM samples WHERE sha256 = $2)`, int16(QueueSighted), digestOf("digest named")); err != nil {
		t.Fatal(err)
	}
	if got := wait(); got != 0 {
		t.Fatalf("wait %v with no pinned claim, want 0", got)
	}

	// An exact-version claim of the last day on a judged file that arrived
	// and was scanned long before it: the clock starts at the claim.
	sight("pkg:npm/p", "1.0", 10*hour)
	if _, err := st.pool.Exec(ctx, `UPDATE samples SET created_at = now() - interval '30 hours' WHERE sha256 = $1`, digestOf("pinned 1.0")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE scans SET scanned_at = now() - interval '30 hours'
		WHERE sample_id IN (SELECT id FROM samples WHERE sha256 = $1)`, digestOf("pinned 1.0")); err != nil {
		t.Fatal(err)
	}
	if got := wait(); got < 10*hour-time.Minute || got > 10*hour+time.Minute {
		t.Errorf("wait %v, want about 10h from the claim", got)
	}
}

// pkgAt makes a fixture a hostile package release created age ago.
func pkgAt(age time.Duration, pkg string) func(*fixture) {
	return func(f *fixture) {
		f.atomscan = "hostile"
		f.created = age
		f.pkg = pkg
		f.version = "1.0.0"
	}
}
