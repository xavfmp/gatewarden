package api

import (
	"strings"
	"testing"

	"gatewarden/internal/version"
)

// TestVersionNeedsSession : la version et l'adresse du code sont données aux
// utilisateurs connectés, pas aux visiteurs.
func TestVersionNeedsSession(t *testing.T) {
	defer func(v, s string) { version.Version, version.Source = v, s }(version.Version, version.Source)
	version.Version, version.Source = "9.8.7", "https://exemple.fr/code"
	c, _, _, _ := server(t)
	if got := c.list(t, "/api/health"); strings.Contains(got, "9.8.7") {
		t.Fatal(got)
	}
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	for _, out := range []map[string]any{c.expect(t, "POST", "/api/login", loginBody, 200, ""), c.expect(t, "GET", "/api/me", "", 200, "")} {
		if out["version"] != "9.8.7" || out["source"] != "https://exemple.fr/code" || out["email"] != "admin@exemple.fr" {
			t.Error(out)
		}
	}
}
