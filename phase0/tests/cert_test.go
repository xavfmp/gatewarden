// Certificats : émission ACME (HTTP-01, avec Pebble) et OCSP stapling.
package phase0

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// readPool charge un fichier PEM dans un magasin de racines.
func readPool(t *testing.T, path string) *x509.CertPool {
	t.Helper()
	pem, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatalf("aucun certificat dans %s", path)
	}
	return pool
}

// eventually répète try jusqu'à ce qu'elle réussisse ou que limit soit écoulée.
func eventually(t *testing.T, limit time.Duration, try func() error) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		err := try()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// pebbleRoot lit la racine qui signe les certificats émis par Pebble (elle
// change à chaque démarrage).
func pebbleRoot(t *testing.T) *x509.CertPool {
	t.Helper()
	c := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: readPool(t, "/certs/pebble.minica.pem")},
	}}
	resp, err := c.Get("https://pebble:15000/roots/0")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	pem, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("racine Pebble illisible")
	}
	return pool
}

// TestACMEHTTP01 : Caddy obtient un certificat pour acme.test par HTTP-01.
// Le nom est distinct de site.test pour ne pas réutiliser un certificat interne.
func TestACMEHTTP01(t *testing.T) {
	cfg := baseConfig([]any{proxyRoute("acme.test")})
	cfg["apps"].(map[string]any)["tls"] = map[string]any{"automation": map[string]any{"policies": []any{
		map[string]any{"issuers": []any{map[string]any{
			"module":                  "acme",
			"ca":                      "https://pebble:14000/dir",
			"trusted_roots_pem_files": []string{"/certs/pebble.minica.pem"},
			// HTTP-01 seulement : c'est ce que le test doit prouver.
			"challenges": map[string]any{"tls-alpn": map[string]any{"disabled": true}},
		}}},
	}}}
	mustLoad(t, cfg)
	client := newClient(t, false, &tls.Config{RootCAs: pebbleRoot(t)})
	eventually(t, 60*time.Second, func() error {
		resp, err := client.Get("https://acme.test/")
		if err == nil {
			resp.Body.Close()
		}
		return err
	})
}

// TestOCSPStapling : pour un certificat chargé depuis un fichier, Caddy joint à
// la poignée de main une réponse OCSP « good ».
func TestOCSPStapling(t *testing.T) {
	cfg := baseConfig([]any{proxyRoute("ocsp.test")})
	cfg["apps"].(map[string]any)["tls"] = map[string]any{"certificates": map[string]any{
		"load_files": []any{map[string]any{"certificate": "/certs/leaf.pem", "key": "/certs/leaf.key"}},
	}}
	mustLoad(t, cfg)
	roots := readPool(t, "/certs/ca.pem")
	eventually(t, 30*time.Second, func() error {
		conn, err := tls.Dial("tcp", "ocsp.test:443", &tls.Config{RootCAs: roots})
		if err != nil {
			return err
		}
		defer conn.Close()
		state := conn.ConnectionState()
		chain := state.VerifiedChains[0]
		resp, err := ocsp.ParseResponseForCert(state.OCSPResponse, chain[0], chain[1])
		if err != nil {
			return err
		}
		if resp.Status != ocsp.Good {
			t.Fatalf("statut OCSP : %d", resp.Status)
		}
		return nil
	})
}
