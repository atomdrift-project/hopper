package main

import (
	"net/http"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper/scanresult"
)

// A stored result is served as the body a scan uploads; without one, and for
// a malformed digest, the route says which.
func TestFileResultRoute(t *testing.T) {
	api, st, _ := verdictAPI(t)
	mux := http.NewServeMux()
	api.registerAPI(mux)
	report := `{"mol":"O(Xe)","traits":[]}`
	sha := hexSum([]byte("script"))
	path := func(sha string) string { return "/v1/files/" + sha + "/result" }

	if w := serve(mux, http.MethodGet, path(sha), http.NoBody); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "no_result") {
		t.Errorf("before any scan: %d %s, want 404 no_result", w.Code, w.Body)
	}
	if w := serve(mux, http.MethodGet, path(strings.Repeat("Z", 64)), http.NoBody); w.Code != http.StatusBadRequest {
		t.Errorf("malformed digest: %d %s, want 400", w.Code, w.Body)
	}

	files, err := scanresult.Decode([]byte(`{"v":8,"scan":{"engine":"3.3.0","ruleset":"r1","at":"2026-12-24T00:00:00Z"},"files":1}
{"sha256":"` + sha + `","size":6,"type":"shell","report":"` + hexSum([]byte(report)) + `","verdict":{"class":"hostile","fires_at":2}}
` + report + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	w := serve(mux, http.MethodGet, path(sha), http.NoBody)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("GET: %d %v %s", w.Code, w.Header(), w.Body)
	}
	got, err := scanresult.Decode(w.Body.Bytes())
	if err != nil {
		t.Fatalf("served body: %v", err)
	}
	if string(got[0].ReportLine) != report {
		t.Errorf("report = %q, want %q", got[0].ReportLine, report)
	}
}
