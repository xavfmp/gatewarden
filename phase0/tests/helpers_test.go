// Tests de validation de la phase 0 : chaque test envoie une configuration à
// l'API d'administration de Caddy puis observe le comportement du proxy.
package phase0

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// adminURL est l'API d'administration de Caddy, visible seulement dans le réseau du banc.
const adminURL = "http://caddy:2019"

// baseConfig renvoie une configuration complète servant routes sur :443, en
// HTTP/1.1, 2 et 3, avec TLS 1.2 au minimum et l'autorité interne de Caddy.
// Le bloc admin est répété à chaque fois : sans lui, Caddy revient à localhost.
func baseConfig(routes []any) map[string]any {
	return map[string]any{
		"admin": map[string]any{"listen": "0.0.0.0:2019", "origins": []string{"caddy:2019"}},
		"apps": map[string]any{
			"pki": map[string]any{"certificate_authorities": map[string]any{
				"local": map[string]any{"install_trust": false},
			}},
			"tls": map[string]any{"automation": map[string]any{"policies": []any{
				map[string]any{"issuers": []any{map[string]any{"module": "internal"}}},
			}}},
			"http": map[string]any{"servers": map[string]any{"srv0": map[string]any{
				"listen":                  []string{":443"},
				"protocols":               []string{"h1", "h2", "h3"},
				"tls_connection_policies": []any{map[string]any{"protocol_min": "tls1.2"}},
				"routes":                  routes,
			}}},
		},
	}
}

// proxyRoute renvoie la route qui relaie host vers le service d'exemple, après
// avoir appliqué handlersBefore (WAF, CrowdSec…).
func proxyRoute(host string, handlersBefore ...any) map[string]any {
	handlers := append(handlersBefore, map[string]any{
		"handler":   "reverse_proxy",
		"upstreams": []any{map[string]any{"dial": "upstream:8080"}},
	})
	return map[string]any{
		"match":  []any{map[string]any{"host": []string{host}}},
		"handle": handlers,
	}
}

// loadConfig charge cfg à chaud et renvoie le statut et le corps de la réponse.
// Il réessaie tant que l'API d'administration n'est pas encore joignable.
func loadConfig(t *testing.T, cfg map[string]any) (int, string) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := http.Post(adminURL+"/load", "application/json", bytes.NewReader(data))
		if err == nil {
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(body)
		}
		if time.Now().After(deadline) {
			t.Fatalf("API d'administration injoignable : %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// mustLoad charge cfg et fait échouer le test si Caddy la refuse.
func mustLoad(t *testing.T, cfg map[string]any) {
	t.Helper()
	if status, body := loadConfig(t, cfg); status != http.StatusOK {
		t.Fatalf("configuration refusée (%d) : %s", status, body)
	}
}

// internalRoots renvoie un magasin contenant la racine de l'autorité interne de Caddy.
func internalRoots(t *testing.T) *x509.CertPool {
	t.Helper()
	resp, err := http.Get(adminURL + "/pki/ca/local")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var ca struct {
		Root string `json:"root_certificate"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ca); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(ca.Root)) {
		t.Fatal("racine interne illisible")
	}
	return pool
}

// newClient renvoie un client HTTPS qui fait confiance à l'autorité interne.
// h3 choisit HTTP/3 (QUIC) ; sinon HTTP/2. tlsCfg peut être nil ; s'il porte déjà
// des racines (RootCAs), elles sont conservées.
func newClient(t *testing.T, h3 bool, tlsCfg *tls.Config) *http.Client {
	t.Helper()
	if tlsCfg == nil {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.RootCAs == nil {
		tlsCfg.RootCAs = internalRoots(t)
	}
	if h3 {
		tr := &http3.Transport{TLSClientConfig: tlsCfg}
		t.Cleanup(func() { tr.Close() })
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg, ForceAttemptHTTP2: true}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

// getEventually répète GET url pendant 15 s au plus : après un chargement,
// Caddy émet les certificats en arrière-plan.
func getEventually(t *testing.T, c *http.Client, url string) (*http.Response, string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		resp, err := c.Get(url)
		if err == nil {
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			return resp, string(body)
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s : %v", url, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
