package main

import (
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
