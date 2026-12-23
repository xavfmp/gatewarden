package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestHealth : la sonde de santé répond sans authentification.
func TestHealth(t *testing.T) {
	rec := httptest.NewRecorder()
	Health(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != `{"status":"ok"}`+"\n" {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
}
