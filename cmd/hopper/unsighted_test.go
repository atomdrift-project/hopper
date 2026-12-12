package main

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/atomdrift-project/hopper/store"
)

// Only the bug's victims qualify: a package accused for other exact releases,
// nothing convicting this one, and no range or unscoped claim it might sit in.
func TestMisconvictedFollowsTheBug(t *testing.T) {
	sha := "05dd4c7566df75e4b683f656cb870a9b26dcb73411a6b22957023feb2e06abb4"
	pkg := "pkg:npm/%40nx/devkit"
	claim := func(subject, affected, kind string) store.Sighting {
		return store.Sighting{Source: "osv", Operator: "osv", Subject: subject, Affected: affected, Claim: kind}
	}
	other := claim(pkg, "20.9.0, 21.5.0", "malicious")
	for _, tc := range []struct {
		name string
		file []store.Sighting
		pkg  []store.Sighting
		want bool
	}{
		{"no claim at all: convicted on other evidence", nil, nil, false},
		{"other releases", nil, []store.Sighting{other}, true},
		{"other releases, spelled =", nil, []store.Sighting{claim(pkg, "= 21.5.0", "malicious")}, true},
		{"this release", nil, []store.Sighting{other, claim(pkg, "17.2.8", "malicious")}, false},
		{"every release", nil, []store.Sighting{other, claim(pkg, "*", "malicious")}, false},
		{"also unscoped", nil, []store.Sighting{other, claim(pkg, "", "malicious")}, false},
		{"also a range", nil, []store.Sighting{other, claim(pkg, "<21.6.0", "malicious")}, false},
		{"vulnerable only", nil, []store.Sighting{claim(pkg, "20.9.0", "vulnerable")}, false},
		{"the file itself", []store.Sighting{claim(sha, "", "malicious")}, []store.Sighting{other}, false},
	} {
		if got := misconvicted(tc.file, tc.pkg, "17.2.8"); got != tc.want {
			t.Errorf("%s: misconvicted=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// The walk keeps only bad releases of the asked ecosystems and sources that
// the bug convicted.
func TestFindUnsightedKeepsOnlyUnaccusedReleases(t *testing.T) {
	_, st, pool := verdictAPI(t)
	ctx := t.Context()
	add := func(name, version, label, source string) string {
		t.Helper()
		sum := sha256.Sum256([]byte(name + "@" + version))
		if _, err := pool.Exec(ctx, `WITH n AS (
				INSERT INTO names (name) VALUES ($1) ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id)
			INSERT INTO samples (sha256, name_id, version, label, label_source, file_type)
			SELECT $2, id, $3, $4::label, $5, 'npm' FROM n`, name, sum[:], version, label, source); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(sum[:])
	}
	devkit := "pkg:npm/%40nx/devkit"
	clean := add(devkit, "17.2.8", "bad", "promoter")
	add(devkit, "21.5.0", "bad", "promoter")            // named by the claim
	add(devkit, "18.0.4", "bad", "harvest")             // another source
	add(devkit, "19.0.0", "good", "promoter")           // not bad
	add("pkg:cargo/devkit", "1.0.0", "bad", "promoter") // another ecosystem
	cleanPy := add("pkg:pypi/num2words", "0.5.14", "bad", "promoter")
	add("pkg:npm/unaccused", "1.0.0", "bad", "promoter") // convicted on other evidence
	if _, err := pool.Exec(ctx, `INSERT INTO sightings (source, subject, operator, claim, affected) VALUES
			('osv', $1, 'osv', 'malicious', '20.9.0, 21.5.0'), ('osv', 'pkg:pypi/num2words', 'osv', 'malicious', '0.5.15')`,
		devkit); err != nil {
		t.Fatal(err)
	}
	got, err := findUnsighted(ctx, pool, st, []string{"npm", "pypi"}, []string{"promoter"}, packageFileTypes)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].SHA256 != clean || got[1].SHA256 != cleanPy {
		t.Errorf("unsighted %+v: want devkit 17.2.8 and num2words 0.5.14", got)
	}
}
