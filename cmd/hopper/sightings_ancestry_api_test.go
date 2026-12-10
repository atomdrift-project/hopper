package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

// The ancestry check answers only for a file hopper knows, and says complete
// once it has looked.
func TestSightingsAncestryAPIRequiresCompleteKnownLineage(t *testing.T) {
	api, st, _ := verdictAPI(t)
	ctx := t.Context()
	content := []byte("a file someone might have sighted")
	sha := hexSum(content)
	request := func(query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/v1/sightings/ancestry?"+query, http.NoBody)
		w := httptest.NewRecorder()
		api.handleSightingsAncestry(w, r)
		return w
	}
	if w := request("sha256=" + sha); w.Code != http.StatusNotFound {
		t.Fatalf("unknown sample = %d: %s", w.Code, w.Body.String())
	}
	if _, err := st.Ingest(ctx, []store.Arrival{{SHA256: digestOf(sha), Size: int64(len(content)), Path: "good/sample", Label: "good"}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	w := request("sha256=" + sha)
	var body struct {
		Complete bool                                `json:"complete"`
		BySHA256 map[string]hopper.SightingsAncestry `json:"by_sha256"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || !body.Complete || !body.BySHA256[sha].Checked {
		t.Fatalf("clear check = %d: %s", w.Code, w.Body.String())
	}
	if _, err := hopper.AddSightingsToStore(ctx, st, []hopper.Sighting{{Subject: sha, Source: "triage"}}, "test"); err != nil {
		t.Fatal(err)
	}
	w = request("sha256=" + sha)
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || len(body.BySHA256[sha].Sightings) != 1 {
		t.Fatalf("sighted check = %d: %s", w.Code, w.Body.String())
	}
	for _, query := range []string{"", "sha256=invalid"} {
		if w := request(query); w.Code != http.StatusBadRequest {
			t.Fatalf("invalid query %q = %d", query, w.Code)
		}
	}
}
