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
