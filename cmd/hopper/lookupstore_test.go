package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/atomdrift-project/hopper"
)

// /v1/lookup from the verdict store: the artifact's own record and the
// ledger's word on it, raised by what it holds or points at that atomscan
// holds hostile or the ledger convicts at a hostile rung.
func TestLookupFromStore(t *testing.T) {
	api, _, pool := verdictAPI(t)
	ctx := t.Context()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	file := func(bytes string, class string, firesAt int) string {
		t.Helper()
		sha := hexSum([]byte(bytes))
		exec(`INSERT INTO samples (sha256) VALUES (decode($1, 'hex'))`, sha)
		if class != "" {
			exec(`INSERT INTO verdicts (sample_id, formed_at, outcome, class, scanner_id, fires_at, ruleset)
				SELECT id, now(), 'ok', $2, 1, $3, 'r1' FROM samples WHERE sha256 = decode($1, 'hex')`,
				sha, class, firesAt)
			exec(`INSERT INTO scans (sample_id, scanned_at, ruleset) SELECT id, now(), 'r1' FROM samples WHERE sha256 = decode($1, 'hex')`, sha)
		}
		return sha
	}
	// cite records operators' claims about subject. A package claim names the
	// releases it convicts in affected; a digest needs none.
	cite := func(subject, affected string, operators ...string) {
		t.Helper()
		for _, op := range operators {
			exec(`INSERT INTO sightings (source, subject, operator, affected, claim, basis)
				VALUES ($1, $2, $1, $3, 'malicious', 'hosted')`, op, subject, affected)
		}
	}
	declare := func(sha, name, version string) {
		t.Helper()
		exec(`INSERT INTO names (name) VALUES ($1) ON CONFLICT DO NOTHING`, name)
		exec(`INSERT INTO refs (sample_id, name_id, version, kind)
			SELECT s.id, n.id, $3, 'dependency' FROM samples s, names n WHERE s.sha256 = decode($1, 'hex') AND n.name = $2`,
			sha, name, version)
	}
	get := func(sha string) (int, hopper.LookupRecord) {
		t.Helper()
		rec := httptest.NewRecorder()
		api.handleV1Lookup(rec, httptest.NewRequest(http.MethodGet, "/v1/lookup?sha256="+sha, http.NoBody))
		var out hopper.LookupRecord
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, out
	}

	clean := file("a clean script", "benign", -1)
	if code, r := get(clean); code != http.StatusOK || r.State != hopper.StateAnalyzed || r.FiresAt == nil || *r.FiresAt != -1 || len(r.RaisedBy) != 0 {
		t.Errorf("clean file = %d %+v, want analyzed, fires at -1, raised by nothing", code, r)
	}

	pending := hexSum([]byte("held, not scanned"))
	exec(`INSERT INTO samples (sha256) VALUES (decode($1, 'hex'))`, pending)
	if code, r := get(pending); code != http.StatusOK || r.State != hopper.StatePending {
		t.Errorf("unscanned file = %d %+v, want pending", code, r)
	}

	// An archive holding a hostile member is raised to the member's level.
	member := file("a hostile member", "hostile", 12)
	archive := file("an archive", "benign", -1)
	exec(`INSERT INTO contents (parent_id, listed_at, child_ids, paths)
		SELECT a.id, now(), ARRAY[m.id], ARRAY['lib/evil.js'] FROM samples a, samples m
		WHERE a.sha256 = decode($1, 'hex') AND m.sha256 = decode($2, 'hex')`, archive, member)
	code, r := get(archive)
	if code != http.StatusOK || r.FiresAt == nil || *r.FiresAt != 12 || len(r.RaisedBy) != 1 ||
		r.RaisedBy[0].Kind != "member" || r.RaisedBy[0].Why != hopper.RaisedDetected || *r.RaisedBy[0].SHA256 != member {
		t.Errorf("archive = %d %+v, want raised to 12 by its member, detected", code, r)
	}

	// A package declaring a release three operators convict is raised by the
	// ledger; one declaring a release a single prediction names is not.
	convicted := file("a package with a convicted dependency", "benign", -1)
	declare(convicted, "pkg:npm/evil-dep", "1.0.0")
	cite("pkg:npm/evil-dep", "1.0.0", "aikido", "socket", "osv")
	code, r = get(convicted)
	if code != http.StatusOK || r.FiresAt == nil || *r.FiresAt != 1 || len(r.RaisedBy) != 1 ||
		r.RaisedBy[0].Why != hopper.RaisedCorroborated || r.RaisedBy[0].Name != "pkg:npm/evil-dep" {
		t.Errorf("package = %d %+v, want raised to 1 by its dependency, corroborated", code, r)
	}
	other := file("a package with another release of that dependency", "benign", -1)
	declare(other, "pkg:npm/evil-dep", "1.0.1")
	if code, r := get(other); code != http.StatusOK || len(r.RaisedBy) != 0 {
		t.Errorf("package = %d %+v, want nothing raised by a release the claims do not name", code, r)
	}
	weak := file("a package with a weakly cited dependency", "benign", -1)
	declare(weak, "pkg:npm/rumoured-dep", "2.0.0")
	cite("pkg:npm/rumoured-dep", "2.0.0", "aikido")
	exec(`UPDATE sightings SET basis = 'predicted' WHERE subject = 'pkg:npm/rumoured-dep'`)
	if code, r := get(weak); code != http.StatusOK || len(r.RaisedBy) != 0 || r.FiresAt == nil || *r.FiresAt != -1 {
		t.Errorf("package = %d %+v, want nothing raised by one prediction", code, r)
	}

	// The ledger's word on the file itself tightens its own level, and a
	// digest nothing stored stands on the ledger alone.
	cited := file("a file three operators convict", "benign", -1)
	cite(cited, "", "aikido", "socket", "osv")
	if code, r := get(cited); code != http.StatusOK || r.FiresAt == nil || *r.FiresAt != 1 || len(r.RaisedBy) != 0 {
		t.Errorf("cited file = %d %+v, want its own level tightened to 1", code, r)
	}
	unseen := hexSum([]byte("bytes hopper never held"))
	cite(unseen, "", "aikido", "socket", "osv")
	if code, r := get(unseen); code != http.StatusOK || r.FiresAt == nil || *r.FiresAt != 1 || r.EngineVersion != nil {
		t.Errorf("unheld but convicted = %d %+v, want a ledger-only record at 1", code, r)
	}
	if code, _ := get(hexSum([]byte("nothing at all"))); code != http.StatusNotFound {
		t.Errorf("unknown = %d, want 404", code)
	}
}

func TestLookupReleaseFiles(t *testing.T) {
	api, _, pool := verdictAPI(t)
	ctx := t.Context()
	name := "pkg:pypi/example"
	wheel, source := hexSum([]byte("wheel")), hexSum([]byte("source"))
	confirmed := "2026-11-12T16:00:00Z"
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO names (name) VALUES ($1)`, name)
	for _, file := range []struct {
		sha, filename, class string
		level                int
	}{
		{wheel, "example-1.0-py3-none-any.whl", "benign", -1},
		{source, "example-1.0.tar.gz", "hostile", 3},
	} {
		exec(`INSERT INTO samples (sha256, name_id, version, provenance)
			SELECT decode($1, 'hex'), id, '1.0', jsonb_build_object('artifact', jsonb_build_object('filename', $2::text))
			FROM names WHERE name = $3`, file.sha, file.filename, name)
		exec(`INSERT INTO verdicts (sample_id, formed_at, scanner_id, outcome, class, fires_at, ruleset)
			SELECT id, '2026-11-12T15:00:00Z', 1, 'ok', $2, $3, 'r1'
			FROM samples WHERE sha256 = decode($1, 'hex')`, file.sha, file.class, file.level)
		exec(`INSERT INTO scans (sample_id, scanned_at, ruleset, confirmed_at)
			SELECT id, '2026-11-12T17:00:00Z', 'r1', $2::text::timestamptz
			FROM samples WHERE sha256 = decode($1, 'hex')`, file.sha, confirmed)
	}
	get := func(query string) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		api.handleV1Lookup(w, httptest.NewRequest(http.MethodGet, "/v1/lookup?"+query, http.NoBody))
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK {
			t.Fatalf("lookup %s = %d %s (%v)", query, w.Code, w.Body.String(), err)
		}
		return body
	}
	release := queryPURL(name + "@1.0")
	body := get(release)
	files, ok := body["files"].([]any)
	if !ok || len(files) != 2 || body["sha256"] != source || body["analyzed_at"] != confirmed {
		t.Fatalf("release response: %+v", body)
	}
	wheelFile, ok := files[0].(map[string]any)
	if !ok || wheelFile["file_name"] != "example-1.0-py3-none-any.whl" || wheelFile["sha256"] != wheel {
		t.Fatalf("wheel entry: %+v", files[0])
	}
	wheelPURL, ok := wheelFile["purl"].(string)
	if !ok {
		t.Fatalf("wheel entry has no PURL string: %+v", wheelFile)
	}
	qualified := queryPURL(wheelPURL)
	if exact := get(qualified); exact["sha256"] != wheel {
		t.Fatalf("qualified file lookup: %+v", exact)
	}
	if artifact := get(qualified + "&artifact=1"); artifact["sha256"] != wheel || artifact["analyzed_at"] != confirmed {
		t.Fatalf("artifact metadata: %+v", artifact)
	}
	if digest := get("sha256=" + wheel); digest["files"] != nil || digest["analyzed_at"] != confirmed {
		t.Fatalf("digest lookup: %+v", digest)
	}
	if brief := get(release + "&files=0"); brief["files"] != nil || brief["sha256"] != source {
		t.Fatalf("release verdict without files: %+v", brief)
	}

	// Single-artifact release resolves ?artifact=1 without an explicit file_name,
	// and ?predecessor=1 returns the latest prior release (and matches wheel shape).
	nuget := "pkg:nuget/ScoutWall"
	v131, v132 := hexSum([]byte("scoutwall 1.3.1")), hexSum([]byte("scoutwall 1.3.2"))
	exec(`INSERT INTO names (name) VALUES ($1)`, nuget)
	for _, rel := range []struct{ sha, ver, fn string }{
		{v131, "1.3.1", "ScoutWall.1.3.1.nupkg"},
		{v132, "1.3.2", "ScoutWall.1.3.2.nupkg"},
	} {
		exec(`INSERT INTO samples (sha256, name_id, version, provenance)
			SELECT decode($1, 'hex'), id, $2, jsonb_build_object('artifact', jsonb_build_object('filename', $3::text))
			FROM names WHERE name = $4`, rel.sha, rel.ver, rel.fn, nuget)
	}
	if art := get(queryPURL(nuget+"@1.3.1") + "&artifact=1"); art["sha256"] != v131 || art["file_name"] != "ScoutWall.1.3.1.nupkg" {
		t.Fatalf("single-file artifact lookup: %+v", art)
	}
	if pred := get(queryPURL(nuget+"@1.3.2") + "&predecessor=1&file_name=ScoutWall.1.3.2.nupkg"); pred["sha256"] != v131 || pred["file_name"] != "ScoutWall.1.3.1.nupkg" {
		t.Fatalf("predecessor lookup: %+v", pred)
	}
	// Multi-artifact release (PyPI) picks the matching wheel variant from prior release.
	wheel2 := hexSum([]byte("wheel 2.0"))
	exec(`INSERT INTO samples (sha256, name_id, version, provenance)
		SELECT decode($1, 'hex'), id, '2.0', jsonb_build_object('artifact', jsonb_build_object('filename', 'example-2.0-py3-none-any.whl'))
		FROM names WHERE name = $2`, wheel2, name)
	if pred := get(queryPURL(name+"@2.0") + "&predecessor=1&file_name=example-2.0-py3-none-any.whl"); pred["sha256"] != wheel {
		t.Fatalf("pypi wheel predecessor lookup: %+v", pred)
	}
}

func queryPURL(purl string) string { return "purl=" + url.QueryEscape(purl) }
