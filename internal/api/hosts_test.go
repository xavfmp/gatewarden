package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// hostBody est la saisie d'un hôte pour un domaine donné.
func hostBody(domain string, version int) string {
	return fmt.Sprintf(`{"domains":[%q],"scheme":"http","targetHost":"app","targetPort":80,"tls":"internal","http3":true,"enabled":true,"version":%d}`, domain, version)
}

// list renvoie le corps brut d'un GET réussi.
func (c *client) list(t *testing.T, path string) string {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s : %d %s", path, rec.Code, rec.Body)
	}
	return rec.Body.String()
}

// TestHostsCRUD : créer, lister, lire, modifier, supprimer ; Caddy suit.
func TestHostsCRUD(t *testing.T) {
	c, f, _, _ := signedIn(t)
	if got := c.list(t, "/api/hosts"); strings.TrimSpace(got) != "[]" {
		t.Fatal(got)
	}
	out := c.expect(t, "POST", "/api/hosts", hostBody("A.fr", 0), 201, "")
	if out["id"] != float64(1) || out["version"] != float64(1) || !strings.Contains(f.last(), `"a.fr"`) {
		t.Fatal(out, f.last())
	}
	c.expect(t, "GET", "/api/hosts/1", "", 200, "")
	c.expect(t, "PUT", "/api/hosts/1", hostBody("b.fr", 1), 200, "")
	if !strings.Contains(f.last(), `"b.fr"`) || strings.Contains(f.last(), `"a.fr"`) {
		t.Fatal(f.last())
	}
	c.expect(t, "DELETE", "/api/hosts/1?version=2", "", 200, "")
	if strings.Contains(f.last(), `"b.fr"`) {
		t.Fatal(f.last())
	}
	c.expect(t, "GET", "/api/hosts/1", "", 404, "not_found")
	c.expect(t, "DELETE", "/api/hosts/1?version=2", "", 404, "not_found")
	c.expect(t, "GET", "/api/hosts/abc", "", 404, "not_found")
}

// TestHostErrors : validation, domaine pris et version périmée.
func TestHostErrors(t *testing.T) {
	c, _, _, _ := signedIn(t)
	out := c.expect(t, "POST", "/api/hosts", hostBody("a b", 0), 422, "validation")
	fields, _ := json.Marshal(out["fields"])
	if string(fields) != `[{"code":"invalid_domain","field":"domains"}]` {
		t.Fatal(string(fields))
	}
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, "")
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 409, "domain_taken")
	c.expect(t, "PUT", "/api/hosts/1", hostBody("a.fr", 1), 200, "")
	c.expect(t, "PUT", "/api/hosts/1", hostBody("c.fr", 1), 409, "stale")
}

// TestRejectedConfigNotSaved : si Caddy refuse, la base reste inchangée.
func TestRejectedConfigNotSaved(t *testing.T) {
	c, f, _, _ := signedIn(t)
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, "")
	f.reject = "port occupé"
	out := c.expect(t, "POST", "/api/hosts", hostBody("b.fr", 0), 422, "config_rejected")
	if out["detail"] != "port occupé" {
		t.Fatal(out)
	}
	c.expect(t, "DELETE", "/api/hosts/1?version=1", "", 422, "config_rejected")
	if got := c.list(t, "/api/hosts"); !strings.Contains(got, "a.fr") || strings.Contains(got, "b.fr") {
		t.Fatal(got)
	}
	if got := c.list(t, "/api/audit"); strings.Contains(got, "b.fr") || strings.Contains(got, "host.delete") {
		t.Fatal(got)
	}
}

// TestConcurrentCreatesBothApplied : aucune écriture n'écrase l'autre.
func TestConcurrentCreatesBothApplied(t *testing.T) {
	c, f, _, _ := signedIn(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			other := *c // même session, client distinct
			if code, out := other.do(t, "POST", "/api/hosts", hostBody(fmt.Sprintf("h%d.fr", i), 0)); code != 201 {
				t.Errorf("%d %v", code, out)
			}
		}()
	}
	wg.Wait()
	for i := range 8 {
		if !strings.Contains(f.last(), fmt.Sprintf(`"h%d.fr"`, i)) {
			t.Errorf("h%d.fr absent de la dernière configuration", i)
		}
	}
}

// TestAuditRecordsWhoAndWhat : chaque changement est journalisé avec son auteur.
func TestAuditRecordsWhoAndWhat(t *testing.T) {
	c, _, _, _ := signedIn(t)
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, "")
	c.expect(t, "DELETE", "/api/hosts/1?version=1", "", 200, "")
	got := c.list(t, "/api/audit?limit=2")
	for _, want := range []string{`"action":"host.delete"`, `"action":"host.create"`, `"user":"admin@exemple.fr"`, `"object":"a.fr"`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s absent : %s", want, got)
		}
	}
	if strings.Contains(got, "user.login") {
		t.Error("limit ignoré")
	}
}

// TestStatus : l'état du moteur et le dernier échec.
func TestStatus(t *testing.T) {
	c, _, _, _ := signedIn(t)
	if out := c.expect(t, "GET", "/api/status", "", 200, ""); out["caddy"] != true || out["lastError"] != "" {
		t.Fatal(out)
	}
}

// TestRequiresAuth : rien n'est accessible sans session.
func TestRequiresAuth(t *testing.T) {
	c, _, _, _ := server(t)
	for _, r := range [][2]string{{"GET", "/api/hosts"}, {"POST", "/api/hosts"}, {"GET", "/api/hosts/1"},
		{"PUT", "/api/hosts/1"}, {"DELETE", "/api/hosts/1"}, {"GET", "/api/audit"}, {"GET", "/api/status"}} {
		c.expect(t, r[0], r[1], "{}", 401, "unauthorized")
	}
}

// TestLostReplyRestoresDatabaseConfig : si l'issue d'un chargement est inconnue,
// Caddy reçoit de nouveau la configuration de la base.
func TestLostReplyRestoresDatabaseConfig(t *testing.T) {
	c, f, s, _ := signedIn(t)
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, "")
	f.lose = true
	c.expect(t, "POST", "/api/hosts", hostBody("b.fr", 0), 500, "internal")
	if got := f.last(); !strings.Contains(got, `"a.fr"`) || strings.Contains(got, `"b.fr"`) {
		t.Fatalf("Caddy diverge de la base : %s", got)
	}
	if s.LastError() != "" {
		t.Fatal(s.LastError())
	}
}

// TestDeleteStaleReturns409 : on ne supprime pas un hôte qu'un autre vient de
// modifier.
func TestDeleteStaleReturns409(t *testing.T) {
	c, _, _, _ := signedIn(t)
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, "")
	c.expect(t, "PUT", "/api/hosts/1", hostBody("a.fr", 1), 200, "")
	c.expect(t, "DELETE", "/api/hosts/1?version=1", "", 409, "stale")
	c.expect(t, "DELETE", "/api/hosts/1", "", 409, "stale")
	c.expect(t, "GET", "/api/hosts/1", "", 200, "")
	c.expect(t, "DELETE", "/api/hosts/1?version=2", "", 200, "")
	c.expect(t, "DELETE", "/api/hosts/1?version=2", "", 404, "not_found")
}

// TestAuditShowsWhatChanged : une modification dit ce qui a changé.
func TestAuditShowsWhatChanged(t *testing.T) {
	c, _, _, _ := signedIn(t)
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, "")
	c.expect(t, "PUT", "/api/hosts/1", strings.Replace(hostBody("a.fr", 1), `"targetPort":80`, `"targetPort":8080`, 1), 200, "")
	if got := c.list(t, "/api/audit?limit=1"); !strings.Contains(got, `"detail":"targetPort: 80 → 8080"`) || !strings.Contains(got, `"object":"a.fr"`) {
		t.Fatal(got)
	}
}

// TestDomainTakenAcrossKinds : un nom n'appartient qu'à un hôte, quelle que soit
// sa variante et l'ordre de création.
func TestDomainTakenAcrossKinds(t *testing.T) {
	c, _, _, _ := signedIn(t)
	redirect := func(domain string) string {
		return fmt.Sprintf(`{"kind":"redirect","domains":[%q],"redirectUrl":"https://z.fr","redirectCode":301,"tls":"internal","enabled":true}`, domain)
	}
	if out := c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, ""); out["kind"] != "proxy" {
		t.Fatal(out)
	}
	c.expect(t, "POST", "/api/hosts", redirect("a.fr"), 409, "domain_taken")
	if out := c.expect(t, "POST", "/api/hosts", redirect("b.fr"), 201, ""); out["kind"] != "redirect" || out["redirectUrl"] != "https://z.fr" {
		t.Fatal(out)
	}
	c.expect(t, "POST", "/api/hosts", hostBody("b.fr", 0), 409, "domain_taken")
}

// TestWildcardRedirect : « *.a.fr » peut mener à www.a.fr si cet hôte existe à
// part, puisqu'un nom exact l'emporte ; sinon la redirection bouclerait.
func TestWildcardRedirect(t *testing.T) {
	c, _, _, _ := signedIn(t)
	body := func(version int) string {
		return fmt.Sprintf(`{"kind":"redirect","domains":["*.a.fr"],"redirectUrl":"https://www.a.fr","redirectCode":302,"tls":"internal","enabled":true,"version":%d}`, version)
	}
	if got := code(c.expect(t, "POST", "/api/hosts", body(0), 422, "validation")); got != "redirectUrl:redirect_loop" {
		t.Fatal(got)
	}
	off := strings.Replace(hostBody("www.a.fr", 0), `"enabled":true`, `"enabled":false`, 1)
	c.expect(t, "POST", "/api/hosts", off, 201, "")
	c.expect(t, "POST", "/api/hosts", body(0), 422, "validation") // inactif : non servi
	c.expect(t, "PUT", "/api/hosts/1", hostBody("www.a.fr", 1), 200, "")
	out := c.expect(t, "POST", "/api/hosts", body(0), 201, "")
	c.expect(t, "PUT", fmt.Sprintf("/api/hosts/%v", out["id"]), body(1), 200, "")
}
