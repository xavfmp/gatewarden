// Protocoles et TLS : HTTP/2, HTTP/3, échange de clés post-quantique, TLS 1.2 minimum.
package phase0

import (
	"crypto/tls"
	"net/http"
	"strings"
	"testing"
)

// loadProxy charge la configuration minimale : site.test relayé vers l'exemple.
func loadProxy(t *testing.T) {
	t.Helper()
	mustLoad(t, baseConfig([]any{proxyRoute("site.test")}))
}

// checkOK vérifie une réponse 200 « ok » sur la version HTTP majeure attendue.
func checkOK(t *testing.T, resp *http.Response, body string, major int) {
	t.Helper()
	if resp.StatusCode != http.StatusOK || body != "ok" || resp.ProtoMajor != major {
		t.Fatalf("statut %d, corps %q, %s ; attendu 200, ok, HTTP/%d", resp.StatusCode, body, resp.Proto, major)
	}
}

// TestProxyHTTP2 : le proxy répond en HTTP/2.
func TestProxyHTTP2(t *testing.T) {
	loadProxy(t)
	resp, body := getEventually(t, newClient(t, false, nil), "https://site.test/")
	checkOK(t, resp, body, 2)
}

// TestProxyHTTP3 : le proxy répond en HTTP/3 (QUIC).
func TestProxyHTTP3(t *testing.T) {
	loadProxy(t)
	resp, body := getEventually(t, newClient(t, true, nil), "https://site.test/")
	checkOK(t, resp, body, 3)
}

// TestMLKEM : un client qui n'accepte que X25519MLKEM768 aboutit, en HTTP/2 et 3.
func TestMLKEM(t *testing.T) {
	loadProxy(t)
	for name, h3 := range map[string]bool{"h2": false, "h3": true} {
		t.Run(name, func(t *testing.T) {
			cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
			resp, _ := getEventually(t, newClient(t, h3, cfg), "https://site.test/")
			if resp.TLS.CurveID != tls.X25519MLKEM768 {
				t.Fatalf("courbe négociée : %v", resp.TLS.CurveID)
			}
		})
	}
}

// TestTLS11Refused : un client limité à TLS 1.1 est refusé.
func TestTLS11Refused(t *testing.T) {
	loadProxy(t)
	// Attendre que le certificat soit servi, pour que l'échec vienne bien du protocole.
	getEventually(t, newClient(t, false, nil), "https://site.test/")
	old := &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	resp, err := newClient(t, false, old).Get("https://site.test/")
	if err == nil {
		resp.Body.Close()
		t.Fatal("TLS 1.1 accepté")
	}
	// Le refus doit venir du serveur (alerte TLS), pas d'une autre panne.
	if !strings.Contains(err.Error(), "protocol version") {
		t.Fatalf("échec pour une autre raison : %v", err)
	}
}
