package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"
)

// corpusCase is one archive of hostile-corpus/hopper/cascade: what scans found
// of it and its contents, and which contents a bad label must and must not
// reach.
type corpusCase struct {
	Archive struct {
		SHA256 string `json:"sha256"`
	} `json:"archive"`
	Findings json.RawMessage `json:"findings"`
	Files    []struct {
		SHA256   string          `json:"sha256"`
		Path     string          `json:"path"`
		Name     string          `json:"claims_name"`
		Signer   string          `json:"signer"`
		Class    string          `json:"class"`
		Trust    string          `json:"trust"`
		Findings json.RawMessage `json:"findings"`
		FiresAt  *int            `json:"fires_at"` // nil unmeasured
		Cutoff   *float64        `json:"cutoff"`   // the model's, as of that scan
	} `json:"files"`
	// Mislabel says why the archive should not be labelled bad at all.
	Mislabel string `json:"mislabel"`
	// ScanMisleads marks a mislabel whose scan looks like malice, so the
	// selection cannot be expected to see through it.
	ScanMisleads bool `json:"scan_misleads"`
	Expect       struct {
		Bad     []expectation `json:"bad"`
		NotGood []expectation `json:"not_good"`
	} `json:"expect"`
}

type expectation struct {
	SHA256 string `json:"sha256"`
	Why    string `json:"why"`
}

// identity is what a file says it is.
type identity struct{ name, signer, trust string }

// load stores the case's archive and contents, all unlabelled, and returns the
// archive's id.
func (c *corpusCase) load(t *testing.T, st *Store) int64 {
	t.Helper()
	ctx := t.Context()
	add := func(sha, class string, who identity, firesAt *int, cutoff *float64, findings json.RawMessage) int64 {
		raw, err := hex.DecodeString(sha)
		if err != nil {
			t.Fatal(err)
		}
		var id int64
		if err := st.pool.QueryRow(ctx, `INSERT INTO samples (sha256) VALUES ($1) RETURNING id`, raw).Scan(&id); err != nil {
			t.Fatal(err)
		}
		report, err := json.Marshal(map[string]json.RawMessage{"traits": findings})
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(report)
		if _, err := st.pool.Exec(ctx, `INSERT INTO verdicts (sample_id, scanner_id, formed_at, outcome, class, fires_at, ruleset, digest, detail, summary)
			VALUES ($1, $2, now(), 'ok', nullif($3, '')::class, $4, 'corpus', $5, $6,
				jsonb_strip_nulls(jsonb_build_object('cutoff', $7::numeric)))`,
			id, atomscan, class, firesAt, digest[:], st.enc.EncodeAll(report, nil), cutoff); err != nil {
			t.Fatal(err)
		}
		if who != (identity{}) {
			if _, err := st.pool.Exec(ctx, `INSERT INTO claims (sample_id, name, signer, ident)
				VALUES ($1, $2, $3, jsonb_build_object('trust', $4::text))`, id, who.name, who.signer, who.trust); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	archive := add(c.Archive.SHA256, "hostile", identity{}, nil, nil, c.Findings)
	children, paths := make([]int64, len(c.Files)), make([]string, len(c.Files))
	for i := range c.Files {
		f := &c.Files[i]
		children[i], paths[i] = add(f.SHA256, f.Class, identity{f.Name, f.Signer, f.Trust}, f.FiresAt, f.Cutoff, f.Findings), f.Path
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO contents (parent_id, listed_at, child_ids, paths) VALUES ($1, now(), $2, $3)`,
		archive, children, paths); err != nil {
		t.Fatal(err)
	}
	return archive
}

// check reports where the files marked differ from those expected.
func (c *corpusCase) check(t *testing.T, got map[string]bool) {
	t.Helper()
	why := map[string]string{}
	for _, e := range c.Expect.Bad {
		why[e.SHA256] = e.Why
	}
	for sha := range got {
		if why[sha] == "" {
			t.Errorf("%.12s marked bad, and should not be", sha)
		}
	}
	if want := min(len(why), cascadeBadLimit); len(got) != want {
		for sha, reason := range why {
			if !got[sha] {
				t.Logf("not marked %.12s: %s", sha, reason)
			}
		}
		t.Errorf("%d files marked, want %d", len(got), want)
	}
}

// corpus returns the cases of one kind in ../../hostile-corpus, which is not
// part of this repository, so a test of them skips where it is absent.
func corpus(t *testing.T, kind string) map[string]*corpusCase {
	t.Helper()
	root := os.Getenv("HOSTILE_CORPUS")
	if root == "" {
		root = filepath.Join("..", "..", "hostile-corpus")
	}
	paths, err := filepath.Glob(filepath.Join(root, "hopper", kind, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Skipf("no cases under %s", root)
	}
	cases := make(map[string]*corpusCase, len(paths))
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		c := new(corpusCase)
		if err := json.Unmarshal(raw, c); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		cases[filepath.Base(path)] = c
	}
	return cases
}

func TestCascadeCorpus(t *testing.T) {
	for name, c := range corpus(t, "cascade") {
		t.Run(name, func(t *testing.T) {
			st := open(t)
			ctx := t.Context()
			archive := c.load(t, st)
			label := func(l string) {
				if _, err := st.pool.Exec(ctx, `UPDATE samples SET label = $2::label, label_source = 'triage' WHERE id = $1`, archive, l); err != nil {
					t.Fatal(err)
				}
				if _, err := st.Cascade(ctx, archive, false); err != nil {
					t.Fatal(err)
				}
			}
			marked := func() map[string]bool {
				rows, err := st.pool.Query(ctx, `SELECT encode(sha256, 'hex') FROM samples WHERE label = 'bad' AND id <> $1`, archive)
				if err != nil {
					t.Fatal(err)
				}
				shas, err := pgx.CollectRows(rows, pgx.RowTo[string])
				if err != nil {
					t.Fatal(err)
				}
				m := map[string]bool{}
				for _, sha := range shas {
					m[sha] = true
				}
				return m
			}
			label("bad")
			got := marked()
			if c.ScanMisleads {
				// The remedy is the archive's label, which takes back all it gave.
				t.Logf("mislabelled (%s): %d files follow the wrong label", c.Mislabel, len(got))
				label("unknown")
				if left := marked(); len(left) > 0 {
					t.Errorf("%d files still bad after the archive's label was corrected", len(left))
				}
				return
			}
			c.check(t, got)
		})
	}
}

// A good archive vouches for what it holds, but for no hostile file and nothing
// inside one.
func TestCascadeCorpusGood(t *testing.T) {
	for name, c := range corpus(t, "cascade-good") {
		t.Run(name, func(t *testing.T) {
			st := open(t)
			ctx := t.Context()
			archive := c.load(t, st)
			if _, err := st.pool.Exec(ctx, `UPDATE samples SET label = 'good', label_source = 'triage' WHERE id = $1`, archive); err != nil {
				t.Fatal(err)
			}
			got, err := st.Cascade(ctx, archive, false)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range c.Expect.NotGood {
				var label string
				if err := st.pool.QueryRow(ctx, `SELECT label::text FROM samples WHERE sha256 = decode($1, 'hex')`, e.SHA256).Scan(&label); err != nil {
					t.Fatal(err)
				}
				if label == "good" {
					t.Errorf("%.12s labelled good: %s", e.SHA256, e.Why)
				}
			}
			if want := len(c.Files) - len(c.Expect.NotGood); got.Good != want {
				t.Errorf("%d files labelled good, want %d", got.Good, want)
			}
		})
	}
}
