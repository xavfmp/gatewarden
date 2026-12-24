package api

import (
	"fmt"
	"strings"
	"testing"
)

// site renvoie un proxy pour name, complété par les champs JSON extra.
func site(name, extra string) string {
	return fmt.Sprintf(`{"domains":[%q],"scheme":"http","targetHost":"app","targetPort":80,"tls":"internal","forceHttps":true,"enabled":true%s}`, name, extra)
}

// portalBody est le portail auth.a.fr.
const portalBody = `{"kind":"portal","domains":["auth.a.fr"],"tls":"internal","forceHttps":true,"enabled":true}`

// TestPortalHost : pas de site réservé sans portail, et le portail reste tant
// qu'un site en dépend.
func TestPortalHost(t *testing.T) {
	c, _, _, _ := signedIn(t)
	refused := func(method, path, body, want string) {
		t.Helper()
		if out := c.expect(t, method, path, body, 422, "validation"); code(out) != want {
			t.Fatal(out)
		}
	}
	private := site("a.fr", `,"access":"members"`)
	refused("POST", "/api/hosts", private, "access:needs_portal")
	c.expect(t, "POST", "/api/hosts", portalBody, 201, "")
	c.expect(t, "POST", "/api/hosts", private, 201, "")
	refused("POST", "/api/hosts", strings.Replace(portalBody, "auth.", "sso.", 1), "kind:portal_exists")
	c.expect(t, "DELETE", "/api/hosts/1?version=1", "", 409, "portal_in_use")
	refused("PUT", "/api/hosts/1", strings.Replace(portalBody, `"enabled":true`, `"enabled":false,"version":1`, 1), "enabled:portal_in_use")
	// Un refus n'a rien gardé : les identifiants tentés ne comptent pas.
	refused("PUT", "/api/hosts/2", site("a.fr", `,"version":1,"access":"selected","accessMembers":[9]`), "accessMembers:invalid")
	c.expect(t, "PUT", "/api/hosts/2", site("a.fr", `,"version":1`), 200, "")
	c.expect(t, "DELETE", "/api/hosts/1?version=1", "", 200, "")
}
