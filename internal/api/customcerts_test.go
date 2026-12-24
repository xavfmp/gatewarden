package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/certs/certstest"
)

// far est une échéance lointaine pour l'horloge des tests.
var far = time.Unix(1_800_000_000, 0).Add(60 * 24 * time.Hour)

// certBody est la saisie d'un certificat importé.
func certBody(name, cert, key string) string {
	data, _ := json.Marshal(map[string]string{"name": name, "certificate": cert, "key": key})
	return string(data)
}

// customHost est un hôte servi avec le certificat id.
func customHost(domain string, id, version int) string {
	return strings.Replace(hostBody(domain, version), `"tls":"internal"`, fmt.Sprintf(`"tls":"custom","certificateId":%d`, id), 1)
}

// code renvoie le champ et le code de la première erreur de validation.
func code(out map[string]any) string {
	fields, _ := out["fields"].([]any)
	if len(fields) == 0 {
		return ""
	}
	f := fields[0].(map[string]any)
	return fmt.Sprint(f["field"], ":", f["code"])
}

// TestCustomCertificatesCRUD : importer, utiliser, renommer, protéger, supprimer.
func TestCustomCertificatesCRUD(t *testing.T) {
	c, f, _, _ := signedIn(t)
	cert, key := certstest.Simple(t, far, "a.fr", "*.a.fr")
	out := c.expect(t, "POST", "/api/certificates/custom", certBody(" Joker ", cert, key), 201, "")
	if out["id"] != float64(1) || out["name"] != "Joker" {
		t.Fatal(out)
	}
	c.expect(t, "POST", "/api/certificates/custom", certBody("Joker", cert, key), 409, "name_taken")
	if strings.Contains(f.last(), "load_pem") {
		t.Fatal("certificat inutilisé chargé")
	}
	if got := code(c.expect(t, "POST", "/api/hosts", customHost("b.fr", 1, 0), 422, "validation")); got != "certificateId:certificate_mismatch" {
		t.Fatal(got)
	}
	if got := code(c.expect(t, "POST", "/api/hosts", customHost("a.fr", 9, 0), 422, "validation")); got != "certificateId:invalid" {
		t.Fatal(got)
	}
	c.expect(t, "POST", "/api/hosts", customHost("x.a.fr", 1, 0), 201, "")
	if !strings.Contains(f.last(), `"load_pem"`) || !strings.Contains(f.last(), `"cert-1"`) {
		t.Fatal(f.last())
	}
	want := fmt.Sprintf(`[{"id":1,"name":"Joker","names":["a.fr","*.a.fr"],"issuer":"Autorité de test","notAfter":%d,"state":"valid","hosts":["x.a.fr"]}]`, far.Unix())
	if got := strings.TrimSpace(c.list(t, "/api/certificates/custom")); got != want {
		t.Fatal(got)
	}
	// L'échéance vient de la base, pas du dossier de Caddy.
	if got := c.list(t, "/api/certificates"); !strings.Contains(got, fmt.Sprintf(`"mode":"custom","state":"valid","notAfter":%d,"issuer":"Autorité de test"`, far.Unix())) {
		t.Fatal(got)
	}
	c.expect(t, "PUT", "/api/certificates/custom/1", certBody("Site", "", ""), 200, "")
	if got := c.list(t, "/api/certificates/custom"); !strings.Contains(got, `"name":"Site"`) || !strings.Contains(got, `"a.fr"`) {
		t.Fatal(got)
	}
	c.expect(t, "DELETE", "/api/certificates/custom/1", "", 409, "certificate_in_use")
	c.expect(t, "DELETE", "/api/hosts/1?version=1", "", 200, "")
	c.expect(t, "DELETE", "/api/certificates/custom/1", "", 200, "")
	c.expect(t, "DELETE", "/api/certificates/custom/1", "", 404, "not_found")
	c.expect(t, "PUT", "/api/certificates/custom/1", certBody("x", "", ""), 404, "not_found")
	audit := c.list(t, "/api/audit")
	for _, w := range []string{"certificate.create", "certificate.update", "certificate.delete", "name: Joker → Site"} {
		if !strings.Contains(audit, w) {
			t.Errorf("%s absent : %s", w, audit)
		}
	}
}

// TestCertificateInput : chaque problème s'affiche sous le bon champ.
func TestCertificateInput(t *testing.T) {
	c, _, _, _ := signedIn(t)
	cert, key := certstest.Simple(t, far, "a.fr")
	_, otherKey := certstest.Simple(t, far, "a.fr")
	old, oldKey := certstest.Simple(t, far.Add(-61*24*time.Hour), "a.fr")
	for want, body := range map[string]string{
		"name:required":                   certBody(" ", cert, key),
		"certificate:required":            certBody("x", "", key),
		"key:required":                    certBody("x", cert, " "),
		"certificate:invalid_certificate": certBody("x", "bonjour", key),
		"key:invalid_key":                 certBody("x", cert, "bonjour"),
		"key:key_mismatch":                certBody("x", cert, otherKey),
		"certificate:certificate_expired": certBody("x", old, oldKey),
	} {
		if got := code(c.expect(t, "POST", "/api/certificates/custom", body, 422, "validation")); got != want {
			t.Errorf("%s, attendu %s", got, want)
		}
	}
	c.expect(t, "POST", "/api/certificates/custom", certBody("x", cert, key), 201, "")
	if got := code(c.expect(t, "PUT", "/api/certificates/custom/1", certBody("x", cert, ""), 422, "validation")); got != "key:required" {
		t.Error(got)
	}
}

// TestReplaceCertificate : un remplaçant qui ne couvre plus un hôte est refusé et
// rien ne change ; un bon remplaçant recharge Caddy.
func TestReplaceCertificate(t *testing.T) {
	c, f, _, _ := signedIn(t)
	cert, key := certstest.Simple(t, far, "a.fr", "b.fr")
	c.expect(t, "POST", "/api/certificates/custom", certBody("Site", cert, key), 201, "")
	c.expect(t, "POST", "/api/hosts", customHost("b.fr", 1, 0), 201, "")
	before, list := f.last(), c.list(t, "/api/certificates/custom")
	narrow, narrowKey := certstest.Simple(t, far, "a.fr")
	out := c.expect(t, "PUT", "/api/certificates/custom/1", certBody("Site", narrow, narrowKey), 422, "certificate_mismatch")
	if out["detail"] != "b.fr" || f.last() != before || c.list(t, "/api/certificates/custom") != list {
		t.Fatal(out)
	}
	next, nextKey := certstest.Simple(t, far.Add(24*time.Hour), "*.x.fr", "b.fr")
	c.expect(t, "PUT", "/api/certificates/custom/1", certBody("Site", next, nextKey), 200, "")
	encoded, _ := json.Marshal(next)
	if !strings.Contains(f.last(), string(encoded)) {
		t.Fatal("nouveau certificat non chargé")
	}
	f.reject = "non"
	c.expect(t, "PUT", "/api/certificates/custom/1", certBody("Site", cert, key), 422, "config_rejected")
	if got := c.list(t, "/api/certificates/custom"); !strings.Contains(got, "*.x.fr") {
		t.Fatal(got)
	}
}

// TestPrivateKeyNeverReturned : la clé ne sort ni par l'API, ni par l'audit, ni
// par les journaux, même si Caddy la citait dans un refus.
func TestPrivateKeyNeverReturned(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	c, f, s, _ := signedIn(t)
	cert, key := certstest.Simple(t, far, "a.fr")
	secret := strings.Split(key, "\n")[1] // première ligne du corps de la clé
	seen := fmt.Sprint(c.expect(t, "POST", "/api/certificates/custom", certBody("Site", cert, key), 201, ""))
	seen += fmt.Sprint(c.expect(t, "PUT", "/api/certificates/custom/1", certBody("Site", cert, key), 200, ""))
	seen += fmt.Sprint(c.expect(t, "POST", "/api/hosts", customHost("a.fr", 1, 0), 201, ""))
	quoted, _ := json.Marshal(key)
	f.reject = "clé refusée : " + key + " " + string(quoted)
	seen += fmt.Sprint(c.expect(t, "DELETE", "/api/hosts/1?version=1", "", 422, "config_rejected"))
	s.Reapply(t.Context())
	for _, path := range []string{"/api/certificates/custom", "/api/certificates", "/api/hosts", "/api/audit", "/api/status"} {
		seen += c.list(t, path)
	}
	if s.LastError() == "" || strings.Contains(seen+logs.String(), secret) {
		t.Fatal("clé privée visible : ", seen, logs.String())
	}
}

// TestCustomCertificatesNeedAuth : rien n'est accessible sans session.
func TestCustomCertificatesNeedAuth(t *testing.T) {
	c, _, _, _ := server(t)
	for _, r := range [][2]string{{"GET", "/api/certificates/custom"}, {"POST", "/api/certificates/custom"},
		{"PUT", "/api/certificates/custom/1"}, {"DELETE", "/api/certificates/custom/1"}} {
		c.expect(t, r[0], r[1], "{}", 401, "unauthorized")
	}
}
