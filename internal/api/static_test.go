package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// TestStatic : les fichiers de l'interface, avec index.html pour les autres
// chemins, sans jamais masquer l'API.
func TestStatic(t *testing.T) {
	s, _ := newService(t)
	h := NewRouter(s, RouterConfig{Static: fstest.MapFS{
		"index.html":    {Data: []byte("page")},
		"assets/app.js": {Data: []byte("code")},
	}})
	for path, want := range map[string]struct {
		status int
		body   string
	}{
		"/":              {200, "page"},
		"/hosts":         {200, "page"},
		"/assets/app.js": {200, "code"},
		"/assets":        {200, "page"},
		"/api/nimporte":  {404, `"not_found"`},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want.status || !strings.Contains(rec.Body.String(), want.body) {
			t.Errorf("%s : %d %s", path, rec.Code, rec.Body)
		}
	}
}

// TestRefusesProxiedRequests : l'interface publiée par un proxy (dont Gatewarden
// lui-même, avec une cible sur le port 81) est refusée, sauf choix explicite.
func TestRefusesProxiedRequests(t *testing.T) {
	s, _ := newService(t)
	for _, allow := range []bool{false, true} {
		h := NewRouter(s, RouterConfig{AllowProxied: allow})
		for _, header := range []string{"X-Forwarded-For", "X-Forwarded-Host", "Via", "Forwarded"} {
			req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
			req.Header.Set(header, "x")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if want := map[bool]int{false: 403, true: 200}[allow]; rec.Code != want {
				t.Errorf("%s, AllowProxied=%t : %d", header, allow, rec.Code)
			}
		}
	}
}
