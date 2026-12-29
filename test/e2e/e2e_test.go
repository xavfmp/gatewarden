// Tests de bout en bout : tout passe par l'API publique et le réseau, comme pour
// un utilisateur.
package e2e

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

const (
	admin    = "http://gatewarden:81"
	email    = "e2e@exemple.test"
	password = "mot de passe des tests e2e" // compte jetable du banc
)

// session est un client connecté à l'API.
type session struct {
	http *http.Client
	csrf string
}

// call envoie une requête à l'API et décode la réponse.
func (s *session) call(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	data, _ := json.Marshal(body)
	req, err := http.NewRequest(method, admin+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", s.csrf)
	resp, err := s.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// login crée le compte au premier appel, puis se connecte.
func login(t *testing.T) *session {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	s := &session{http: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
	eventually(t, 30*time.Second, func() error {
		resp, err := s.http.Get(admin + "/api/health")
		if err == nil {
			resp.Body.Close()
		}
		return err
	})
	if _, out := s.call(t, "GET", "/api/setup", nil); out["needed"] == true {
		if code, out := s.call(t, "POST", "/api/setup", map[string]string{"token": os.Getenv("SETUP_TOKEN"), "email": email, "password": password}); code != 201 {
			t.Fatalf("initialisation : %d %v", code, out)
		}
	}
	code, out := s.call(t, "POST", "/api/login", map[string]string{"email": email, "password": password})
	if code != 200 {
		t.Fatalf("connexion : %d %v", code, out)
	}
	s.csrf = out["csrf"].(string)
	return s
}

// hostFor décrit un hôte vers le service d'exemple.
func hostFor(domain, tlsMode string, port int) map[string]any {
	return map[string]any{"domains": []string{domain}, "scheme": "http", "targetHost": "upstream",
		"targetPort": port, "tls": tlsMode, "http3": tlsMode != "none", "enabled": true}
}

// create ajoute un hôte et renvoie sa réponse.
func (s *session) create(t *testing.T, h map[string]any) map[string]any {
	t.Helper()
	code, out := s.call(t, "POST", "/api/hosts", h)
	if code != 201 {
		t.Fatalf("création : %d %v", code, out)
	}
	return out
}

// eventually répète check jusqu'à réussite ou expiration.
func eventually(t *testing.T, d time.Duration, check func() error) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// pool charge des certificats au format PEM.
func pool(pem []byte, err error) (*x509.CertPool, error) {
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("certificats illisibles")
	}
	return p, nil
}

// internalRoots lit la racine de l'autorité interne dans le volume de données.
func internalRoots() (*x509.CertPool, error) {
	return pool(os.ReadFile("/gwdata/caddy/pki/authorities/local/root.crt"))
}

// pebbleRoots demande à Pebble la racine de ses certificats.
func pebbleRoots() (*x509.CertPool, error) {
	api, err := pool(os.ReadFile("/src/certs/pebble.minica.pem"))
	if err != nil {
		return nil, err
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: api}}}
	resp, err := c.Get("https://pebble:15000/roots/0")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return pool(io.ReadAll(resp.Body))
}

// fetch lit https://domain/ avec les racines données, en HTTP/2 ou en HTTP/3.
func fetch(roots func() (*x509.CertPool, error), domain string, h3 bool) (status int, proto, body string, err error) {
	ca, err := roots()
	if err != nil {
		return 0, "", "", err
	}
	cfg := &tls.Config{RootCAs: ca}
	var rt http.RoundTripper
	if h3 {
		tr := &http3.Transport{TLSClientConfig: cfg}
		defer tr.Close()
		rt = tr
	} else {
		tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, DisableKeepAlives: true}
		rt = tr
	}
	resp, err := (&http.Client{Transport: rt, Timeout: 5 * time.Second}).Get("https://" + domain + "/")
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Proto, string(data), err
}

// serves attend que domain réponde status avec le protocole proto.
func serves(t *testing.T, roots func() (*x509.CertPool, error), domain string, h3 bool, status int, proto string) {
	t.Helper()
	eventually(t, 60*time.Second, func() error {
		got, p, body, err := fetch(roots, domain, h3)
		if err != nil {
			return err
		}
		if got != status || p != proto || (status == 200 && body != "ok") {
			return fmt.Errorf("%s : %d %s %q", domain, got, p, body)
		}
		return nil
	})
}

// TestSetupThenHostInternalTLS : du premier démarrage à un site servi en HTTP/2
// et HTTP/3 avec l'autorité interne.
func TestSetupThenHostInternalTLS(t *testing.T) {
	if os.Getenv("E2E_PHASE") != "" {
		t.Skip()
	}
	login(t).create(t, hostFor("internal.test", "internal", 8080))
	serves(t, internalRoots, "internal.test", false, 200, "HTTP/2.0")
	serves(t, internalRoots, "internal.test", true, 200, "HTTP/3.0")
}

// TestACMEHost : un certificat est obtenu auprès d'un serveur ACME.
func TestACMEHost(t *testing.T) {
	login(t).create(t, hostFor("acme.test", "acme", 8080))
	serves(t, pebbleRoots, "acme.test", false, 200, "HTTP/2.0")
}

// TestForceHTTPS : HTTP redirige vers HTTPS.
func TestForceHTTPS(t *testing.T) {
	h := hostFor("redirect.test", "internal", 8080)
	h["forceHttps"] = true
	login(t).create(t, h)
	c := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get("http://redirect.test/chemin?q=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 308 || resp.Header.Get("Location") != "https://redirect.test/chemin?q=1" {
		t.Fatal(resp.StatusCode, resp.Header.Get("Location"))
	}
}

// TestUnreachableTarget : cible injoignable → 502, et l'hôte reste corrigeable.
func TestUnreachableTarget(t *testing.T) {
	s := login(t)
	created := s.create(t, hostFor("down.test", "internal", 9999))
	serves(t, internalRoots, "down.test", false, 502, "HTTP/2.0")
	fixed := hostFor("down.test", "internal", 8080)
	fixed["version"] = created["version"]
	if code, out := s.call(t, "PUT", fmt.Sprintf("/api/hosts/%v", created["id"]), fixed); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	serves(t, internalRoots, "down.test", false, 200, "HTTP/2.0")
}

// TestExactHostUnderWildcard : un nom exact créé après « *. » a sa propre cible
// et son propre certificat ; le joker sert les autres noms.
func TestExactHostUnderWildcard(t *testing.T) {
	s := login(t)
	s.create(t, hostFor("*.wild.test", "internal", 9999))
	s.create(t, hostFor("app.wild.test", "acme", 8080))
	serves(t, pebbleRoots, "app.wild.test", false, 200, "HTTP/2.0")
	serves(t, internalRoots, "other.wild.test", false, 502, "HTTP/2.0")
}

// TestAdminThroughProxyRefused : un hôte visant le port 81 ne publie pas
// l'interface.
func TestAdminThroughProxyRefused(t *testing.T) {
	h := hostFor("admin.test", "none", 81)
	h["targetHost"] = "127.0.0.1"
	login(t).create(t, h)
	req, _ := http.NewRequest("GET", "http://gatewarden/api/setup", nil)
	req.Host = "admin.test"
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 403 || !strings.Contains(string(body), "proxied") {
		t.Fatal(resp.StatusCode, string(body))
	}
}

// TestTargetNeverSeesSessionCookie : le cookie de l'interface n'est pas relayé.
func TestTargetNeverSeesSessionCookie(t *testing.T) {
	login(t).create(t, hostFor("cookie.test", "none", 8080))
	req, _ := http.NewRequest("GET", "http://gatewarden/headers", nil)
	req.Host = "cookie.test"
	req.Header.Set("Cookie", "a=1; gw_session=secret; b=2")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if s := string(body); !strings.Contains(s, "Cookie: a=1; b=2") || strings.Contains(s, "gw_session") {
		t.Fatal(s)
	}
}

// TestCertificateStatus : un certificat obtenu est « valid » ; une obtention
// impossible (nom que Pebble ne peut pas joindre) est « failed » avec sa raison.
func TestCertificateStatus(t *testing.T) {
	s := login(t)
	s.create(t, hostFor("status.test", "internal", 8080))
	s.create(t, hostFor("unreachable.test", "acme", 8080))
	eventually(t, 90*time.Second, func() error {
		resp, err := s.http.Get(admin + "/api/certificates")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var list []struct{ Domain, State, Error string }
		if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
			return err
		}
		got := map[string]string{}
		for _, c := range list {
			got[c.Domain] = c.State
			if c.State == "failed" && c.Error == "" {
				return fmt.Errorf("échec sans raison : %s", c.Domain)
			}
		}
		if got["status.test"] != "valid" || got["unreachable.test"] != "failed" {
			return fmt.Errorf("%v", got)
		}
		return nil
	})
}

// TestWildcardWithDNS01 : un certificat générique est obtenu en publiant le
// défi dans un vrai serveur DNS (RFC 2136). La clé est celle de dns/named.conf.
func TestWildcardWithDNS01(t *testing.T) {
	if os.Getenv("E2E_PHASE") != "" {
		t.Skip()
	}
	s := login(t)
	code, account := s.call(t, "POST", "/api/dns/accounts", map[string]any{"name": "banc", "provider": "rfc2136",
		"settings": map[string]string{"server": "dnsserver:53", "key_name": "gatewarden.", "key_alg": "hmac-sha256",
			"key": "Z2F0ZXdhcmRlbi1lMmUtdHNpZy1rZXktMDEyMzQ1Njc="}})
	if code != 201 {
		t.Fatalf("compte : %d %v", code, account)
	}
	h := hostFor("*.dns01.test", "acme", 8080)
	h["dnsAccountId"] = account["id"]
	s.create(t, h)
	serves(t, pebbleRoots, "app.dns01.test", false, 200, "HTTP/2.0")
}

// TestRedirectHost : la redirection garde le chemin demandé, sans le décoder.
func TestRedirectHost(t *testing.T) {
	login(t).create(t, map[string]any{"kind": "redirect", "domains": []string{"old.test"}, "tls": "internal", "enabled": true,
		"redirectUrl": "https://new.test", "redirectCode": 301, "keepPath": true})
	eventually(t, 60*time.Second, func() error {
		ca, err := internalRoots()
		if err != nil {
			return err
		}
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca}, DisableKeepAlives: true}
		// RoundTrip ne suit pas les redirections.
		req, _ := http.NewRequest("GET", "https://old.test/a%2Fb?x=1", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if got := resp.Header.Get("Location"); resp.StatusCode != 301 || got != "https://new.test/a%2Fb?x=1" {
			return fmt.Errorf("%d %q", resp.StatusCode, got)
		}
		return nil
	})
}

// TestNotFoundHost : un domaine fermé répond 404 avec un certificat valide.
func TestNotFoundHost(t *testing.T) {
	login(t).create(t, map[string]any{"kind": "notfound", "domains": []string{"closed.test"}, "tls": "internal", "enabled": true, "pageTitle": "Fermé"})
	serves(t, internalRoots, "closed.test", false, 404, "HTTP/2.0")
}

// importedKey est la clé des certificats importés : jetable et fixe, pour que
// run.sh vérifie qu'aucune de ses lignes n'atteint les journaux.
const importedKey = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg6BqAfETIj9XREE95
ucWaaJDfXSbqiNx7puoss3A8v0ShRANCAASYdwKOHOAlWQB7AizKHIcukKI2Mety
I8NnipJz+MCcu7vr9fECLPRuBVwBEdgp6gsmHzqv+Zap0siXhEcFB368
-----END PRIVATE KEY-----
`

// selfSigned crée un certificat autosigné pour names, sa clé et ses racines.
func selfSigned(t *testing.T, names ...string) (cert, key string, roots func() (*x509.CertPool, error)) {
	t.Helper()
	block, _ := pem.Decode([]byte(importedKey))
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	k := parsed.(*ecdsa.PrivateKey)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: fmt.Sprintf("Import e2e %d", time.Now().UnixNano())}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return string(certPEM), importedKey,
		func() (*x509.CertPool, error) { return pool(certPEM, nil) }
}

// TestImportedCertificate : un certificat importé est servi en HTTP/2 et HTTP/3,
// puis remplacé sans redémarrage ; un nom sous son joker garde le sien.
func TestImportedCertificate(t *testing.T) {
	s := login(t)
	cert, key, roots := selfSigned(t, "*.import.test")
	code, out := s.call(t, "POST", "/api/certificates/custom", map[string]string{"name": "e2e", "certificate": cert, "key": key})
	if code != 201 {
		t.Fatalf("%d %v", code, out)
	}
	h := hostFor("*.import.test", "custom", 8080)
	h["certificateId"] = out["id"]
	s.create(t, h)
	s.create(t, hostFor("own.import.test", "acme", 8080))
	serves(t, roots, "app.import.test", false, 200, "HTTP/2.0")
	serves(t, roots, "app.import.test", true, 200, "HTTP/3.0")
	serves(t, pebbleRoots, "own.import.test", false, 200, "HTTP/2.0")

	cert, key, next := selfSigned(t, "*.import.test")
	if code, out := s.call(t, "PUT", fmt.Sprintf("/api/certificates/custom/%v", out["id"]), map[string]string{"name": "e2e", "certificate": cert, "key": key}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	serves(t, next, "app.import.test", false, 200, "HTTP/2.0")
	serves(t, next, "app.import.test", true, 200, "HTTP/3.0")
	// L'ancien n'est plus jamais servi.
	for range 5 {
		if _, _, _, err := fetch(roots, "app.import.test", false); err == nil {
			t.Fatal("l'ancien certificat est encore servi")
		}
	}
}

// openStream crée un stream vers l'écho du service d'exemple.
func (s *session) openStream(t *testing.T, protocol string, listen, target int) {
	t.Helper()
	code, out := s.call(t, "POST", "/api/streams", map[string]any{"name": "écho " + protocol, "protocol": protocol,
		"listenPort": listen, "targetHost": "upstream", "targetPort": target, "enabled": true})
	if code != 201 {
		t.Fatalf("stream : %d %v", code, out)
	}
}

// echo envoie line sur c et exige qu'elle revienne.
func echo(c net.Conn, line string) error {
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, line+"\n"); err != nil {
		return err
	}
	buf := make([]byte, len(line)+1)
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != line+"\n" {
		return fmt.Errorf("reçu %q", buf)
	}
	return nil
}

// TestTCPStream : un port TCP est relayé ; la connexion ouverte survit à un
// changement de configuration.
func TestTCPStream(t *testing.T) {
	s := login(t)
	s.openStream(t, "tcp", 20000, 9000)
	c, err := net.DialTimeout("tcp", "gatewarden:20000", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := echo(c, "avant"); err != nil {
		t.Fatal(err)
	}
	s.create(t, hostFor("stream-reload.test", "none", 8080))
	if err := echo(c, "après"); err != nil {
		t.Fatal(err)
	}
}

// TestUDPStream : un port UDP est relayé dans les deux sens.
func TestUDPStream(t *testing.T) {
	login(t).openStream(t, "udp", 20000, 9001)
	c, err := net.Dial("udp", "gatewarden:20000")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	eventually(t, 10*time.Second, func() error { return echo(c, "bonjour") })
}

// TestStreamToAdminRefused : un stream ne publie pas l'interface, même par le nom
// du conteneur.
func TestStreamToAdminRefused(t *testing.T) {
	s := login(t)
	for _, target := range []string{"127.0.0.1", "gatewarden", "internal.test"} {
		code, out := s.call(t, "POST", "/api/streams", map[string]any{"name": "x", "protocol": "tcp",
			"listenPort": 20009, "targetHost": target, "targetPort": 81, "enabled": true})
		if code != 422 || !strings.Contains(fmt.Sprint(out), "admin_target") {
			t.Errorf("%s : %d %v", target, code, out)
		}
	}
}

// TestRestartRestoresHosts : après un redémarrage, les sites sont servis sans
// aucune action, et les requêtes déjà enregistrées sont là (second passage de run.sh).
func TestRestartRestoresHosts(t *testing.T) {
	if os.Getenv("E2E_PHASE") != "restart" {
		t.Skip("lancé par run.sh après le redémarrage")
	}
	serves(t, internalRoots, "internal.test", false, 200, "HTTP/2.0")
	serves(t, pebbleRoots, "acme.test", false, 200, "HTTP/2.0")
	login(t).tracked(t)
}

// TestAdminNotOnProxyPorts : les ports du proxy ne donnent jamais l'interface.
func TestAdminNotOnProxyPorts(t *testing.T) {
	for _, host := range []string{"gatewarden", "internal.test", "inconnu.test"} {
		req, _ := http.NewRequest("GET", "http://gatewarden/api/setup", nil)
		req.Host = host
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(string(body), "needed") {
			t.Fatalf("%s : l'API d'administration répond sur le port 80", host)
		}
	}
}

// TestCaddyAdminNotOnNetwork : l'API de Caddy n'écoute que sur une socket Unix.
func TestCaddyAdminNotOnNetwork(t *testing.T) {
	login(t)
	if c, err := net.DialTimeout("tcp", "gatewarden:2019", 2*time.Second); err == nil {
		c.Close()
		t.Fatal("le port 2019 répond")
	}
}

// attack est une injection SQL reconnue par le pare-feu (règle 942100).
const attack = "/?q=1%27%20OR%20%271%27=%271"

// secureClient est un client HTTPS qui accepte l'autorité interne.
func secureClient(t *testing.T) *http.Client {
	t.Helper()
	ca, err := internalRoots()
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca}, ForceAttemptHTTP2: true}}
}

// read envoie la requête et renvoie le statut et le corps.
func read(t *testing.T, c *http.Client, method, url, contentType string, body io.Reader) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

// TestWAF : de l'activation du pare-feu à la règle écartée depuis le blocage,
// comme le ferait un utilisateur ; l'usage normal du site n'est pas gêné.
func TestWAF(t *testing.T) {
	s := login(t)
	protect := func(domain, mode string) map[string]any {
		h := hostFor(domain, "internal", 8080)
		h["waf"] = mode
		return s.create(t, h)
	}
	host := protect("waf.test", "block")
	protect("observe.test", "observe")
	serves(t, internalRoots, "waf.test", false, 200, "HTTP/2.0")
	serves(t, internalRoots, "waf.test", true, 200, "HTTP/3.0")
	serves(t, internalRoots, "observe.test", false, 200, "HTTP/2.0")
	c := secureClient(t)

	code, page := read(t, c, "GET", "https://waf.test"+attack, "", nil)
	_, ref, found := strings.Cut(page, "Reference: ")
	if code != 403 || !found {
		t.Fatalf("%d %q", code, page)
	}
	ref = strings.TrimSpace(ref)
	if code, body := read(t, c, "GET", "https://observe.test"+attack, "", nil); code != 200 || body != "ok" {
		t.Fatalf("observation : %d %q", code, body)
	}

	// La frontière est celle d'un navigateur : courte, elle apparaîtrait dans des
	// données aléatoires, et Coraza refuserait l'envoi.
	// Un envoi de fichier, un flux et un WebSocket passent.
	file := io.MultiReader(strings.NewReader("------WebKitFormBoundary7MA4YWxkTrZu0gW\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"),
		io.LimitReader(rand.Reader, 20<<20), strings.NewReader("\r\n------WebKitFormBoundary7MA4YWxkTrZu0gW--\r\n"))
	if code, body := read(t, c, "POST", "https://waf.test/upload", "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW", file); code != 200 || len(body) != 8 {
		t.Errorf("envoi : %d %q", code, body)
	}
	begin := time.Now()
	resp, err := c.Get("https://waf.test/slow")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(resp.Body, make([]byte, 9)); err != nil || time.Since(begin) > 2*time.Second {
		t.Errorf("premier morceau après %v : %v", time.Since(begin), err)
	}
	resp.Body.Close()
	ca, _ := internalRoots()
	conn, err := tls.Dial("tcp", "waf.test:443", &tls.Config{RootCAs: ca})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprint(conn, "GET /ws HTTP/1.1\r\nHost: waf.test\r\nUser-Agent: e2e\r\nAccept: */*\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	ws := bufio.NewReader(conn)
	if status, err := ws.ReadString('\n'); err != nil || !strings.Contains(status, " 101 ") {
		t.Fatalf("WebSocket : %q %v", status, err)
	}
	for line := "x"; line != "\r\n"; {
		if line, err = ws.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Fprint(conn, "bonjour\n")
	if line, err := ws.ReadString('\n'); err != nil || line != "bonjour\n" {
		t.Errorf("écho : %q %v", line, err)
	}

	// La référence de la page retrouve le blocage et la règle en cause.
	req, _ := http.NewRequest("GET", admin+"/api/security/events", nil)
	var events []struct {
		Ref, Host string
		Blocked   bool
		HostID    float64
		Rules     []struct{ ID int }
	}
	eventually(t, 5*time.Second, func() error {
		resp, err := s.http.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if err := json.NewDecoder(resp.Body).Decode(&events); err != nil {
			return err
		}
		if len(events) < 2 {
			return fmt.Errorf("%d événements", len(events))
		}
		return nil
	})
	seen := 0
	for _, e := range events {
		if e.Ref == ref && e.Host == "waf.test" && e.Blocked && e.HostID == host["id"] && len(e.Rules) == 1 && e.Rules[0].ID == 942100 {
			seen++
		}
		if e.Host == "observe.test" && !e.Blocked {
			seen++
		}
	}
	if seen != 2 {
		t.Fatalf("%+v", events)
	}
	path := fmt.Sprintf("/api/hosts/%v/waf-exclusions", host["id"])
	if code, out := s.call(t, "POST", path, map[string]any{"rule": 942100, "version": host["version"]}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if code, body := read(t, c, "GET", "https://waf.test"+attack, "", nil); code != 200 {
		t.Errorf("après l'exception : %d %q", code, body)
	}
	if code, _ := read(t, c, "GET", "https://waf.test/?q=%3Cscript%3Ealert(1)%3C/script%3E", "", nil); code != 403 {
		t.Errorf("autre attaque : %d", code)
	}
}

// security lit une route de la page Sécurité.
func (s *session) security(t *testing.T, path string, out any) int {
	t.Helper()
	resp, err := s.http.Get(admin + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(out)
	return resp.StatusCode
}

// crowdsecStatus est la partie CrowdSec de /api/security/status.
type crowdsecStatus struct {
	CrowdSec struct {
		State     string
		Protected int
		Active    int
		Populated bool
	}
}

// TestCrowdSec : un site protégé répond aux adresses libres, et lui seul est
// journalisé pour CrowdSec.
func TestCrowdSec(t *testing.T) {
	s := login(t)
	protected := hostFor("crowdsec.test", "internal", 8080)
	protected["crowdsec"] = true
	s.create(t, protected)
	s.create(t, hostFor("free.test", "internal", 8080))
	serves(t, internalRoots, "crowdsec.test", false, 200, "HTTP/2.0")
	serves(t, internalRoots, "free.test", false, 200, "HTTP/2.0")
	eventually(t, 30*time.Second, func() error {
		var status crowdsecStatus
		s.security(t, "/api/security/status", &status)
		if c := status.CrowdSec; c.State != "ok" || c.Protected != 1 || !c.Populated || c.Active != 0 {
			return fmt.Errorf("%+v", c)
		}
		return nil
	})
	log, err := os.ReadFile("/gwlogs/access.log")
	if err != nil || !strings.Contains(string(log), "crowdsec.test") || strings.Contains(string(log), "free.test") {
		t.Errorf("journal : %v %.500s", err, log)
	}
}

// TestCrowdSecBanned : une adresse bannie est refusée par le site protégé, pas
// par les autres, et l'interface montre le bannissement.
func TestCrowdSecBanned(t *testing.T) {
	if os.Getenv("E2E_PHASE") != "banned" {
		t.Skip("lancé par run.sh après le bannissement")
	}
	s := login(t)
	answers := func(domain string, want int) error {
		code, _, _, err := fetch(internalRoots, domain, false)
		if err == nil && code != want {
			err = fmt.Errorf("%s : %d, attendu %d", domain, code, want)
		}
		return err
	}
	eventually(t, 30*time.Second, func() error { return answers("crowdsec.test", 403) })
	if err := answers("free.test", 200); err != nil {
		t.Error(err)
	}
	var bans []struct{ Address, Reason string }
	if code := s.security(t, "/api/security/bans", &bans); code != 200 || len(bans) != 1 || bans[0].Address != os.Getenv("BANNED") || bans[0].Reason != "essai-e2e" {
		t.Errorf("%d %+v", code, bans)
	}
	if r := s.refused(t, "crowdsec.test", "crowdsec"); r.Status != 403 {
		t.Errorf("requête refusée : %+v", r)
	}
	// Autorisé, le réseau banni passe aussitôt ; retiré de la liste, il est refusé de nouveau.
	code, out := s.call(t, "POST", "/api/security/allowed", map[string]any{"address": os.Getenv("BANNED"), "note": "banc"})
	if code != 201 {
		t.Fatalf("autorisation : %d %v", code, out)
	}
	if err := answers("crowdsec.test", 200); err != nil {
		t.Error(err)
	}
	if code, out := s.call(t, "DELETE", fmt.Sprintf("/api/security/allowed/%v", out["id"]), nil); code != 200 {
		t.Fatalf("retrait : %d %v", code, out)
	}
	eventually(t, 30*time.Second, func() error { return answers("crowdsec.test", 403) })
}

// TestCrowdSecDown : CrowdSec arrêté, le site répond et l'interface le signale.
func TestCrowdSecDown(t *testing.T) {
	if os.Getenv("E2E_PHASE") != "crowdsec-down" {
		t.Skip("lancé par run.sh après l'arrêt de CrowdSec")
	}
	s := login(t)
	serves(t, internalRoots, "crowdsec.test", false, 200, "HTTP/2.0")
	var status crowdsecStatus
	if s.security(t, "/api/security/status", &status); status.CrowdSec.State != "unreachable" || status.CrowdSec.Populated {
		t.Errorf("%+v", status)
	}
	if code := s.security(t, "/api/security/bans", &struct{}{}); code != 502 {
		t.Errorf("liste : %d", code)
	}
}
