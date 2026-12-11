package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper/store"
)

// An appeal is answered unanalyzed, cleared, queued or upheld, and refused
// with a reason when its digest or organisation id is malformed.
func TestHandleAppeal(t *testing.T) {
	api, st, pool := verdictAPI(t)
	ctx := t.Context()
	flagged, cleared := hexSum([]byte("a file a customer appealed")), hexSum([]byte("a file already cleared"))
	for sha, label := range map[string]string{flagged: "bad", cleared: "good"} {
		if _, err := st.Ingest(ctx, []store.Arrival{{SHA256: digestOf(sha), Size: 10, Path: label + "/" + sha, Label: label}}, store.QueueNew); err != nil {
			t.Fatal(err)
		}
	}
	body := func(sha, oid string) string { return `{"sha256":"` + sha + `","oid":"` + oid + `"}` }

	for name, tc := range map[string]struct{ body, code string }{
		"bad json":       {`{`, "invalid_json"},
		"invalid sha":    {body("nope", "org-a"), "invalid_sha256"},
		"missing oid":    {`{"sha256":"` + flagged + `"}`, "invalid_oid"},
		"oid too long":   {body(flagged, strings.Repeat("o", 65)), "invalid_oid"},
		"oid with space": {body(flagged, "org a"), "invalid_oid"},
		"oid with slash": {body(flagged, "org/a"), "invalid_oid"},
		"short token":    {`{"sha256":"` + flagged + `","oid":"o","token":"0123"}`, "invalid_token"},
		"upper token":    {`{"sha256":"` + flagged + `","oid":"o","token":"0123456789ABCDEF"}`, "invalid_token"},
		"bad ip":         {`{"sha256":"` + flagged + `","oid":"o","ip":"203.0.113"}`, "invalid_ip"},
		"zoned ip":       {`{"sha256":"` + flagged + `","oid":"o","ip":"fe80::1%eth0"}`, "invalid_ip"},
		"token and ip":   {`{"sha256":"` + flagged + `","oid":"o","token":"0123456789abcdef","ip":"203.0.113.9"}`, "invalid_ip"},
	} {
		rec := postJSON(t, api.handleAppeal, "/v1/triage/appeals", tc.body)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"code":"`+tc.code+`"`) {
			t.Errorf("%s: %d %s, want 400 %s", name, rec.Code, rec.Body, tc.code)
		}
	}

	status := func(sha, oid, want string) {
		t.Helper()
		rec := postJSON(t, api.handleAppeal, "/v1/triage/appeals", body(sha, oid))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"`+want+`"`) {
			t.Errorf("appeal of %.8s by %s: %d %s, want %s", sha, oid, rec.Code, rec.Body, want)
		}
	}
	status(hexSum([]byte("never seen")), "org-a", "unanalyzed")
	status(cleared, "org-a", "cleared")
	longest := strings.Repeat("A", 32) + "z9._:-" + strings.Repeat("b", 26)
	status(flagged, longest, "queued")
	status(flagged, "org-a", "queued")
	status(flagged, "org-a", "queued")
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM appeals`).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d appeals recorded, %v; want 2", n, err)
	}

	// cyclotron reviews it and the label stands.
	if _, err := pool.Exec(ctx, `UPDATE appeals SET created_at = now() - interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	if rec := postJSON(t, api.handleReport, "/v1/triage/reports", `{"sha256":"`+flagged+`","type":"appeal"}`); rec.Code != 200 {
		t.Fatalf("appeal report: %d %s", rec.Code, rec.Body)
	}
	status(flagged, "org-a", "upheld")
	status(flagged, "org-b", "queued")
}

// The appeal log shows who appealed, from what the appeal carried: a mapped
// IPv4 address is stored as IPv4, and limit bounds the page.
func TestHandleAppealLog(t *testing.T) {
	api, st, _ := verdictAPI(t)
	ctx := t.Context()
	a, b := hexSum([]byte("appealed by a visitor")), hexSum([]byte("appealed by a customer"))
	for _, sha := range []string{a, b} {
		if _, err := st.Ingest(ctx, []store.Arrival{{SHA256: digestOf(sha), Size: 10, Path: "bad/" + sha, Label: "bad"}}, store.QueueNew); err != nil {
			t.Fatal(err)
		}
	}
	for _, body := range []string{
		`{"sha256":"` + a + `","oid":"atomdrift","ip":"::ffff:203.0.113.9"}`,
		`{"sha256":"` + b + `","oid":"org-a","token":"0123456789abcdef"}`,
	} {
		if rec := postJSON(t, api.handleAppeal, "/v1/triage/appeals", body); rec.Code != 200 {
			t.Fatalf("appeal %s: %d %s", body, rec.Code, rec.Body)
		}
	}
	list := func(query string) (int, []store.AppealRecord) {
		t.Helper()
		rec := httptest.NewRecorder()
		api.handleAppealLog(rec, httptest.NewRequest(http.MethodGet, "/v1/triage/appeals"+query, http.NoBody))
		var body struct{ Appeals []store.AppealRecord }
		if rec.Code == 200 {
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, body.Appeals
	}
	code, got := list("?limit=50")
	if code != 200 || len(got) != 2 {
		t.Fatalf("appeal log: %d, %d appeals; want 200 and 2", code, len(got))
	}
	seen := map[string]store.AppealRecord{}
	for _, r := range got {
		seen[r.SHA256] = r
	}
	if r := seen[a]; r.OID != "atomdrift" || r.IP != "203.0.113.9" || r.Token != "" || r.State != store.AppealStranded {
		t.Errorf("visitor's appeal = %+v; want atomdrift from 203.0.113.9, stranded (never scanned)", r)
	}
	if r := seen[b]; r.OID != "org-a" || r.Token != "0123456789abcdef" || r.IP != "" || r.Label != "bad" {
		t.Errorf("customer's appeal = %+v; want org-a's token, label bad", r)
	}
	if code, got := list("?limit=1"); code != 200 || len(got) != 1 {
		t.Errorf("limit=1: %d, %d appeals", code, len(got))
	}
	if code, _ := list("?limit=0"); code != 400 {
		t.Errorf("limit=0: %d, want 400", code)
	}
}
