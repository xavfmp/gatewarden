package api

import (
	"strings"
	"testing"

	"gatewarden/internal/crowdsec"
)

// TestAllowed : une adresse autorisée est chargée dans Caddy, marquée parmi les bannies et
// notée dans le journal ; la retirer défait tout.
func TestAllowed(t *testing.T) {
	c, engine := securityClient(t, fakeCrowdSec{crowdsec.OK, true})
	shows := func(path, want string) {
		t.Helper()
		if got := c.list(t, path); !strings.Contains(got, want) {
			t.Errorf("%s : %s sans %s", path, got, want)
		}
	}
	c.expect(t, "POST", "/api/hosts", strings.Replace(protectedBody("a.fr", "[]"), `"waf"`, `"crowdsec":true,"waf"`, 1), 201, "")
	shows("/api/security/allowed", "[]")
	shows("/api/security/bans", `"allowed":false`)

	out := c.expect(t, "POST", "/api/security/allowed", `{"address":"198.51.100.9/24","note":" Maison "}`, 201, "")
	if out["address"] != "198.51.100.0/24" || out["note"] != "Maison" {
		t.Error(out)
	}
	if !strings.Contains(engine.last(), `"ranges":["198.51.100.0/24"]`) {
		t.Error("non chargée dans Caddy :", engine.last())
	}
	shows("/api/security/allowed", `"note":"Maison"`)
	shows("/api/security/bans", `"allowed":true`)
	shows("/api/audit", `"action":"allowed.add","object":"198.51.100.0/24"`)

	c.expect(t, "POST", "/api/security/allowed", `{"address":"198.51.100.0/24"}`, 409, "address_taken")
	c.expect(t, "POST", "/api/security/allowed", `{"address":"0.0.0.0/0"}`, 422, "validation")

	c.expect(t, "DELETE", "/api/security/allowed/1", "", 200, "")
	c.expect(t, "DELETE", "/api/security/allowed/1", "", 404, "not_found")
	if strings.Contains(engine.last(), "198.51.100") {
		t.Error("toujours dans Caddy")
	}
	c.cookie = nil
	c.expect(t, "GET", "/api/security/allowed", "", 401, "")
}
