package api

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Comptes DNS des tests : le secret ne doit jamais ressortir.
const (
	secretToken = "jeton-tres-secret-0123456789"
	gandiBody   = `{"name":"Gandi perso","provider":"gandi","settings":{"bearer_token":"` + secretToken + `"}}`
	ovhBody     = `{"name":"OVH","provider":"ovh","settings":{"endpoint":"ovh-eu","application_key":"clef","application_secret":"` + secretToken + `","consumer_key":"autre-secret"}}`
)

// wildcard est un hôte DNS-01 utilisant le compte 1.
const wildcard = `{"domains":["*.a.fr"],"scheme":"http","targetHost":"app","targetPort":80,"tls":"acme","enabled":true,"dnsAccountId":1}`

// TestAccountsCRUD : créer, lister sans secrets, modifier en gardant le secret,
// supprimer ; Caddy reçoit les réglages quand un hôte s'en sert.
func TestAccountsCRUD(t *testing.T) {
	c, f, _, _ := signedIn(t)
	if got := c.list(t, "/api/dns/providers"); !strings.Contains(got, `"id":"ovh"`) || strings.Contains(got, "example") {
		t.Fatal(got)
	}
	c.expect(t, "POST", "/api/dns/accounts", ovhBody, 201, "")
	want := `[{"id":1,"name":"OVH","provider":"ovh","values":{"application_key":"clef","endpoint":"ovh-eu"},"secretsSet":["application_secret","consumer_key"]}]`
	if got := strings.TrimSpace(c.list(t, "/api/dns/accounts")); got != want {
		t.Fatal(got)
	}
	c.expect(t, "POST", "/api/hosts", wildcard, 201, "")
	if !strings.Contains(f.last(), secretToken) {
		t.Fatal("réglages non transmis à Caddy")
	}
	// Un secret laissé vide est conservé.
	c.expect(t, "PUT", "/api/dns/accounts/1", `{"name":"OVH pro","provider":"ovh","settings":{"endpoint":"ovh-ca","application_key":"clef","application_secret":""}}`, 200, "")
	if last := f.last(); !strings.Contains(last, "ovh-ca") || !strings.Contains(last, secretToken) || !strings.Contains(last, "autre-secret") {
		t.Fatal(last)
	}
	c.expect(t, "DELETE", "/api/dns/accounts/1", "", 409, "dns_in_use")
	c.expect(t, "DELETE", "/api/hosts/1?version=1", "", 200, "")
	c.expect(t, "DELETE", "/api/dns/accounts/1", "", 200, "")
	c.expect(t, "DELETE", "/api/dns/accounts/1", "", 404, "not_found")
}

// TestAccountRefused : saisie fausse, nom pris, compte inconnu, changement de
// fournisseur sans ses secrets.
func TestAccountRefused(t *testing.T) {
	c, _, _, _ := signedIn(t)
	out := c.expect(t, "POST", "/api/dns/accounts", `{"name":" ","provider":"gandi","settings":{}}`, 422, "validation")
	fields, _ := json.Marshal(out["fields"])
	if string(fields) != `[{"code":"required","field":"name"},{"code":"required","field":"bearer_token"}]` {
		t.Fatal(string(fields))
	}
	c.expect(t, "POST", "/api/dns/accounts", gandiBody, 201, "")
	c.expect(t, "POST", "/api/dns/accounts", gandiBody, 409, "name_taken")
	c.expect(t, "PUT", "/api/dns/accounts/1", `{"name":"x","provider":"desec","settings":{}}`, 422, "validation")
	c.expect(t, "POST", "/api/hosts", strings.Replace(wildcard, `"dnsAccountId":1`, `"dnsAccountId":7`, 1), 422, "validation")
}

// TestSecretsNeverReturned : ni les réponses, ni le journal, ni les messages de
// Caddy ne contiennent un secret.
func TestSecretsNeverReturned(t *testing.T) {
	c, f, s, _ := signedIn(t)
	var seen strings.Builder
	call := func(method, path, body string) {
		_, out := c.do(t, method, path, body)
		data, _ := json.Marshal(out)
		seen.Write(data)
	}
	call("POST", "/api/dns/accounts", gandiBody)
	f.reject = "API token '" + secretToken + "' appears invalid"
	call("POST", "/api/hosts", wildcard)
	s.Reapply(t.Context())
	seen.WriteString(s.LastError())
	for _, path := range []string{"/api/dns/accounts", "/api/audit", "/api/status"} {
		seen.WriteString(c.list(t, path))
	}
	if strings.Contains(seen.String(), secretToken) || !strings.Contains(seen.String(), "•••") {
		t.Fatal(seen.String())
	}
	var logs strings.Builder
	w := s.Secrets.Writer(&logs)
	io.WriteString(w, `{"error":"bad `+secretToken[:10])
	io.WriteString(w, secretToken[10:]+`"}`+"\n")
	if strings.Contains(logs.String(), secretToken) || !strings.Contains(logs.String(), "bad •••") {
		t.Fatal(logs.String())
	}
}

// TestFileSetting : le contenu saisi est écrit dans un fichier privé dont Caddy
// reçoit le chemin.
func TestFileSetting(t *testing.T) {
	c, f, s, _ := signedIn(t)
	s.options.DataDir = t.TempDir()
	c.expect(t, "POST", "/api/dns/accounts", `{"name":"g","provider":"googleclouddns","settings":{"gcp_project":"p","gcp_application_default":"{\"type\":\"service_account\",\"client_email\":\"a@b.test\",\"private_key\":\"clef privée\"}"}}`, 201, "")
	c.expect(t, "POST", "/api/hosts", wildcard, http.StatusCreated, "")
	files, _ := filepath.Glob(filepath.Join(s.options.DataDir, "dns", "*"))
	if len(files) != 1 || !strings.Contains(f.last(), files[0]) || strings.Contains(f.last(), "clef privée") {
		t.Fatal(files, f.last())
	}
	info, _ := os.Stat(files[0])
	if data, _ := os.ReadFile(files[0]); info.Mode().Perm() != 0o600 || !strings.Contains(string(data), "clef privée") || !strings.Contains(string(data), "oauth2.googleapis.com") {
		t.Fatal(info.Mode(), string(data))
	}
}
