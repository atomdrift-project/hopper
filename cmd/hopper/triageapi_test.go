package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper/store"
)

// selectStatus issues one GET /v1/triage/{queue} and returns its status.
func selectStatus(api *apiServer, queue string) int {
	r := httptest.NewRequest(http.MethodGet, "/v1/triage/"+queue, http.NoBody)
	r.SetPathValue("queue", queue)
	rec := httptest.NewRecorder()
	api.handleTriageSelect(rec, r)
	return rec.Code
}

func TestTriageSelectUnknownQueue(t *testing.T) {
	api, _, _ := verdictAPI(t)

	code := selectStatus(api, "nosuchqueue")
	if code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", code)
	}

	// The 404 names the valid set, so an operator typo is self-correcting.
	r := httptest.NewRequest(http.MethodGet, "/v1/triage/nosuchqueue", http.NoBody)
	r.SetPathValue("queue", "nosuchqueue")
	rec := httptest.NewRecorder()
	api.handleTriageSelect(rec, r)
	var body struct {
		Error struct {
			Queues []string `json:"queues"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.Bytes())
	}
	if want := store.TriageQueueNames(); !slices.Equal(body.Error.Queues, want) {
		t.Errorf("404 body listed %v, the store serves %v", body.Error.Queues, want)
	}
}

// TestTriageRoutesAreReadOnlySafe proves the triage routes are registered on a
// read-only replica — that is the deployment they exist for — and that adding
// them did not accidentally open one of the mutating routes.
func TestTriageRoutesAreReadOnlySafe(t *testing.T) {
	api := &apiServer{readOnly: true}
	mux := http.NewServeMux()
	api.registerAPI(mux)

	for _, path := range []string{"/api/triage/queues", "/v1/triage/new", "/v1/triage/new/depth"} {
		r := httptest.NewRequest(http.MethodGet, path, http.NoBody)
		if _, pattern := mux.Handler(r); pattern == "" {
			t.Errorf("%s is not routed on a read-only replica", path)
		}
	}

	// The ruling endpoint shares the /v1/triage/rulings prefix and must still refuse.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/triage/rulings", http.NoBody))
	if rec.Code != http.StatusForbidden {
		t.Errorf("POST /v1/triage/rulings on a replica: status = %d, want 403", rec.Code)
	}
}

func TestTriageAdmissionBoundsSelectAndDepth(t *testing.T) {
	api, _, _ := verdictAPI(t)
	// Initialize the gate and occupy all of its slots, as concurrent queries do.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	for range triageQuerySlots {
		if !api.admitTriage(rec, req) {
			t.Fatal("failed to acquire an available triage slot")
		}
	}
	for _, depth := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r := httptest.NewRequest(http.MethodGet, "/v1/triage/popular", http.NoBody).WithContext(ctx)
		r.SetPathValue("queue", "popular")
		w := httptest.NewRecorder()
		if depth {
			api.handleTriageDepth(w, r)
		} else {
			api.handleTriageSelect(w, r)
		}
		if len(api.triageSem) != triageQuerySlots {
			t.Fatal("canceled waiter changed the number of held slots")
		}
	}
	busy := httptest.NewRequest(http.MethodGet, "/v1/triage/popular", http.NoBody)
	busy.SetPathValue("queue", "popular")
	busyResponse := httptest.NewRecorder()
	api.handleTriageSelect(busyResponse, busy)
	if busyResponse.Code != http.StatusServiceUnavailable || busyResponse.Header().Get("Retry-After") == "" {
		t.Fatalf("saturated select: status %d, Retry-After %q", busyResponse.Code, busyResponse.Header().Get("Retry-After"))
	}
	for range triageQuerySlots {
		<-api.triageSem
	}
	code := selectStatus(api, "popular")
	if code != http.StatusOK || len(api.triageSem) != 0 {
		t.Fatalf("select after release: status %d, slots held %d", code, len(api.triageSem))
	}
}

func TestTriageTypes(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want []string
		ok   bool
	}{
		{"", nil, true},
		{"pe", []string{"pe"}, true},
		{" PE , elf,pe ", []string{"elf", "pe"}, true},
		{"go_module,c++,x-y.z", []string{"c++", "go_module", "x-y.z"}, true},
		{"pe,", nil, false},
		{"pe,,elf", nil, false},
		{"p'e", nil, false},
		{strings.Repeat("a,", triageMaxTypes) + "a", nil, false},
	} {
		r := httptest.NewRequest(http.MethodGet, "/v1/triage/bad?file_type="+url.QueryEscape(tc.raw), http.NoBody)
		rec := httptest.NewRecorder()
		got, ok := triageTypes(rec, r)
		if ok != tc.ok || !slices.Equal(got, tc.want) {
			t.Errorf("%q: %q, %v; want %q, %v", tc.raw, got, ok, tc.want, tc.ok)
		}
		if !ok && rec.Code != http.StatusBadRequest {
			t.Errorf("%q: status %d, want 400", tc.raw, rec.Code)
		}
	}
}

func TestTriagePopular(t *testing.T) {
	for _, tc := range []struct {
		raw      string
		want, ok bool
	}{
		{"", false, true},
		{"true", true, true},
		{"1", true, true},
		{"false", false, true},
		{"yes", false, false},
	} {
		r := httptest.NewRequest(http.MethodGet, "/v1/triage/bad?popular="+url.QueryEscape(tc.raw), http.NoBody)
		rec := httptest.NewRecorder()
		got, ok := triagePopular(rec, r)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%q: %v, %v; want %v, %v", tc.raw, got, ok, tc.want, tc.ok)
		}
		if !ok && rec.Code != http.StatusBadRequest {
			t.Errorf("%q: status %d, want 400", tc.raw, rec.Code)
		}
	}
}
