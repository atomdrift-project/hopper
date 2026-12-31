package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

func TestClamAVSnapshot(t *testing.T) {
	api, st, pool := verdictAPI(t)
	sha := hexSum([]byte("signature digest"))
	other := hexSum([]byte("next signature digest"))
	post := func(count int, published string, subjects ...string) int {
		t.Helper()
		var body strings.Builder
		enc := json.NewEncoder(&body)
		if err := enc.Encode(map[string]any{"count": count, "published_at": published}); err != nil {
			t.Fatal(err)
		}
		for _, digest := range subjects {
			if err := enc.Encode(map[string]string{"sha256": digest, "claim": "malicious", "note": "Fixture.Signature"}); err != nil {
				t.Fatal(err)
			}
		}
		w := httptest.NewRecorder()
		api.handleClamAVSnapshot(w, httptest.NewRequest(http.MethodPost, "/v1/sightings/clamav-snapshot", strings.NewReader(body.String())))
		return w.Code
	}
	stamp := time.Now().UTC().Add(-time.Hour)
	if code := post(1, stamp.Format(time.RFC3339), sha); code != http.StatusOK {
		t.Fatalf("initial snapshot: HTTP %d", code)
	}
	if code := post(2, stamp.Add(time.Minute).Format(time.RFC3339), other); code != http.StatusBadRequest {
		t.Fatalf("truncated snapshot: HTTP %d", code)
	}
	rows, err := st.Sightings(t.Context(), []string{sha, other})
	if err != nil || len(rows[sha]) != 1 || len(rows[other]) != 0 || rows[sha][0].Operator != "talos" {
		t.Fatalf("partial refresh changed active sightings: %+v, %v", rows, err)
	}
	var attempted bool
	if err := pool.QueryRow(t.Context(), `SELECT attempted_at IS NOT NULL FROM sightings WHERE subject = $1`, sha).Scan(&attempted); err != nil || !attempted {
		t.Fatalf("attempted = %v, %v", attempted, err)
	}
	if code := post(1, stamp.Add(time.Minute).Format(time.RFC3339), other); code != http.StatusOK {
		t.Fatalf("replacement snapshot: HTTP %d", code)
	}
	rows, err = st.Sightings(t.Context(), []string{sha, other})
	if err != nil || len(rows[sha]) != 0 || len(rows[other]) != 1 || rows[other][0].Source != store.ClamAVSource {
		t.Fatalf("replacement sightings: %+v, %v", rows, err)
	}
	r, err := hopper.LookupLedger(t.Context(), st, other, "", "")
	if err != nil || r == nil || !r.UncorroboratedSighting {
		t.Fatalf("one Talos source: %+v, %v", r, err)
	}
}
