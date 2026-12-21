package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// postSightings drives handleSightings with the given body + content type and
// returns the recorder.
func postSightings(t *testing.T, api *apiServer, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/sightings", strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	api.handleSightings(rec, req)
	return rec
}

func TestHandleSightingsStarting(t *testing.T) {
	api := &apiServer{} // db nil
	rec := postSightings(t, api, "application/json", `[]`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

func TestHandleSightingsUppercaseSHANormalized(t *testing.T) {
	api, st, _ := verdictAPI(t)
	ctx := t.Context()

	const upper = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const lower = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	rec := postSightings(t, api, "application/json",
		`[{"source":"vt","subject":"`+upper+`"}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	m, err := st.Sightings(ctx, []string{lower})
	if err != nil {
		t.Fatalf("SightingsFor: %v", err)
	}
	if len(m[lower]) != 1 {
		t.Fatalf("lowercased sha lookup = %d rows, want 1 (subject should be normalized)", len(m[lower]))
	}
}

func TestHandleSightingsRejectsUnscopedLiteLLM(t *testing.T) {
	api, _, _ := verdictAPI(t)
	rec := postSightings(t, api, "application/json",
		`[{"source":"jfrog","relayer":"gauntlet","subject":"pkg:pypi/litellm","affected":"*"}]`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestHandleSightingsJSONArrayAndNDJSON(t *testing.T) {
	api, st, _ := verdictAPI(t)
	ctx := t.Context()

	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// JSON array form.
	rec := postSightings(t, api, "application/json",
		`[{"source":"socket","subject":"`+sha+`","note":"malware"},`+
			`{"source":"aikido","subject":"pkg:npm/evil","note":"malware"}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("array status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp sightingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Changed != 2 {
		t.Fatalf("array changed = %d, want 2", resp.Changed)
	}

	// NDJSON form — one new record, one duplicate of the array push (no change).
	rec = postSightings(t, api, "application/x-ndjson",
		`{"source":"osv","subject":"pkg:npm/evil","note":"MAL-1"}`+"\n"+
			`{"source":"socket","subject":"`+sha+`","note":"malware"}`+"\n")
	if rec.Code != http.StatusOK {
		t.Fatalf("ndjson status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Changed != 1 {
		t.Fatalf("ndjson changed = %d, want 1 (one new, one duplicate)", resp.Changed)
	}

	// Verify the store: purl has two sources now (aikido, osv).
	m, err := st.Sightings(ctx, []string{"pkg:npm/evil"})
	if err != nil {
		t.Fatalf("SightingsFor: %v", err)
	}
	if len(m["pkg:npm/evil"]) != 2 {
		t.Fatalf("purl sightings = %d, want 2", len(m["pkg:npm/evil"]))
	}
}

// A NUL, which Postgres text cannot hold, used to fail the whole batch: one
// claim quoting an indicator carved from a binary kept a feed from storing
// anything. It is dropped from free text, and a row with one in its identity
// is refused alone.
func TestHandleSightingsNUL(t *testing.T) {
	api, st, _ := verdictAPI(t)
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	rec := postSightings(t, api, "application/json",
		`[{"source":"wormsign","subject":"`+sha+`","note":"c2 http://www.iec.ch\u0000\u0000 (suspicious)","filename":"a\u0000.js"},`+
			`{"source":"wormsign","subject":"pkg:npm/evil\u0000","affected":"1.0.0"}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	m, err := st.Sightings(t.Context(), []string{sha, "pkg:npm/evil"})
	if err != nil {
		t.Fatal(err)
	}
	if got := m[sha]; len(got) != 1 || got[0].Note != "c2 http://www.iec.ch (suspicious)" || got[0].FileName != "a.js" {
		t.Errorf("stored %+v, want one sighting with the NULs dropped", got)
	}
	if got := m["pkg:npm/evil"]; len(got) != 0 {
		t.Errorf("stored %+v under a subject that held a NUL", got)
	}
}

func TestHandleSightingsBadJSON(t *testing.T) {
	api, _, _ := verdictAPI(t)

	rec := postSightings(t, api, "application/json", `{not json`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}
