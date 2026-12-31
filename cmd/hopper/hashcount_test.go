package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/atomdrift-project/hopper/store"
)

func TestPublishHashCountToStore(t *testing.T) {
	api, writer, _ := verdictAPI(t)
	t.Setenv("HOPPER_HASH_COUNT_FILE", "")
	t.Setenv("HOPPER_HASH_COUNT_DB", "")
	request := httptest.NewRequest(http.MethodGet, "/v1/stats/hashes", http.NoBody)
	response := httptest.NewRecorder()
	api.handleHashCount(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing snapshot returned %d", response.Code)
	}
	if err := writeDailyHashCount(t.Context(), writer, ""); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	api.handleHashCount(response, request)
	var count store.HashCount
	if err := json.Unmarshal(response.Body.Bytes(), &count); err != nil ||
		response.Code != http.StatusOK || count.Total != 0 || count.AsOf <= 0 {
		t.Fatalf("published count status=%d count=%+v err=%v", response.Code, count, err)
	}
}
