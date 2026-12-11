package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper/store"
)

func postJSON(t *testing.T, h http.HandlerFunc, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h(rec, r)
	return rec
}

// TestTriageWritesRefusedOnReplica proves the triage writes are behind the
// read-only front door. A logical subscriber is a writable Postgres primary, so
// a write reaching one diverges it from the publisher until replication wedges.
func TestTriageWritesRefusedOnReplica(t *testing.T) {
	mux := http.NewServeMux()
	(&apiServer{readOnly: true}).registerAPI(mux)

	for _, path := range []string{"/v1/triage/reports", "/v1/triage/appeals", "/api/cleave-result"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`)))
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST %s on a replica: status = %d, want 403", path, rec.Code)
		}
	}

	// And they ARE served on a primary, or the refusal above proves nothing.
	primary := http.NewServeMux()
	(&apiServer{}).registerAPI(primary)
	for _, path := range []string{"/v1/triage/reports", "/v1/triage/appeals", "/api/cleave-result"} {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		if _, pattern := primary.Handler(r); pattern == "" {
			t.Errorf("POST %s is not routed on a primary", path)
		}
	}
}

// A report needs a sha256 and a type; a type it does not know is warned about,
// not refused: "re", "gap" and "fpr" are other producers' and the set is open.
func TestHandleReportRejectsBadInput(t *testing.T) {
	api, st, _ := verdictAPI(t)
	content := []byte("a file someone reported on")
	sha := hexSum(content)
	if _, err := st.Ingest(t.Context(), []store.Arrival{{SHA256: digestOf(sha), Size: int64(len(content)), Path: "incoming/a.tgz"}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"invalid sha":  `{"sha256":"nope","type":"bad"}`,
		"missing sha":  `{"type":"bad"}`,
		"empty type":   `{"sha256":"` + sha + `","type":""}`,
		"missing type": `{"sha256":"` + sha + `"}`,
		"bad json":     `{`,
	} {
		if rec := postJSON(t, api.handleReport, "/v1/triage/reports", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, rec.Code)
		}
	}
	if rec := postJSON(t, api.handleReport, "/v1/triage/reports", `{"sha256":"`+sha+`","type":"gap"}`); rec.Code != http.StatusOK {
		t.Errorf("unknown-but-legitimate type: status = %d %s, want 200", rec.Code, rec.Body)
	}
}

// A recomputed scan posted back queues the file for a whole rescan; a request
// without its scan is refused, and the file stays.
func TestHandleCleaveResultQueuesRescan(t *testing.T) {
	api, st, pool := verdictAPI(t)
	content := []byte("a file whose scan was recomputed")
	sha := hexSum(content)
	if _, err := st.Ingest(t.Context(), []store.Arrival{{SHA256: digestOf(sha), Size: int64(len(content)), Path: "good/a.tgz", Label: "good"}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `DELETE FROM queue`); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"absent result": `{"sha256":"` + sha + `"}`,
		"invalid sha":   `{"sha256":"nope","result":{"fs":[]}}`,
		"bad json":      `{`,
	} {
		if rec := postJSON(t, api.handleCleaveResult, "/api/cleave-result", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, rec.Code)
		}
	}
	result := `{"tv":"traits-42","fs":[{"sha":"` + sha + `","type":"elf","dp":0,"ts":[{"l":4}]}]}`
	rec := postJSON(t, api.handleCleaveResult, "/api/cleave-result", `{"sha256":"`+sha+`","result":`+result+`}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"queued"`) {
		t.Fatalf("cleave result: %d %s, want queued", rec.Code, rec.Body)
	}
	var queued int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM queue q JOIN samples s ON s.id = q.sample_id WHERE s.sha256 = $1`,
		digestOf(sha)).Scan(&queued); err != nil || queued != 1 {
		t.Errorf("%d queue rows, %v; want the file queued once", queued, err)
	}
	if _, err := st.LabelOf(t.Context(), digestOf(sha)); err != nil {
		t.Errorf("the file is gone: %v", err)
	}
}
