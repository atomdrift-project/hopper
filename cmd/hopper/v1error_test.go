package main

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// A handler that announced its content and then failed used to send the error
// under the content's length, which clients read as a truncated body.
func TestV1ErrorDropsAnnouncedLength(t *testing.T) {
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Length", "6209771")
	v1Error(rec, http.StatusUnprocessableEntity, "extraction_failed", "Extraction failed.")
	if got := rec.Header().Get("Content-Length"); got != "" && got != strconv.Itoa(rec.Body.Len()) {
		t.Errorf("Content-Length = %s for a %d-byte body", got, rec.Body.Len())
	}
	if rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("status = %d", rec.Code)
	}
}
