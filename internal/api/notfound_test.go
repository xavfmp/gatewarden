package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestNotFoundPage : l'aperçu demande une session et n'enregistre rien ; la fiche garde
// une page de la taille maximale, que l'écriture en JSON peut doubler.
func TestNotFoundPage(t *testing.T) {
	c, f, _, _ := signedIn(t)
	out := c.expect(t, "POST", "/api/notfound/page", `{"pageTitle":"Fermé"}`, 200, "")
	if !strings.Contains(out["html"].(string), "<h1>Fermé</h1>") {
		t.Fatal(out)
	}
	page := strings.Repeat(`"`, 64<<10)
	body, _ := json.Marshal(map[string]any{"kind": "notfound", "domains": []string{"a.fr"}, "tls": "internal", "enabled": true, "pageHtml": page})
	c.expect(t, "POST", "/api/hosts", string(body), 201, "")
	if got := c.expect(t, "GET", "/api/hosts/1", "", 200, ""); got["pageHtml"] != page || !strings.Contains(f.last(), `\"\"`) {
		t.Fatal("page non gardée")
	}
	c.cookie = nil
	c.expect(t, "POST", "/api/notfound/page", `{}`, 401, "")
}
