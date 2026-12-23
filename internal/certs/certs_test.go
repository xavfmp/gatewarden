package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// write crée un certificat au nom de fichier que Caddy donnerait.
func write(t *testing.T, dir, issuer, name string, notAfter time.Time) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA " + issuer},
		NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(dir, issuer, name)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(d, name+".crt"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestReadCertificate : émetteur selon le mode, joker, absence.
func TestReadCertificate(t *testing.T) {
	dir := t.TempDir()
	soon, late := time.Now().Add(24*time.Hour).Truncate(time.Second), time.Now().Add(60*24*time.Hour).Truncate(time.Second)
	write(t, dir, "local", "a.fr", soon)
	write(t, dir, "acme-v02.api.letsencrypt.org-directory", "a.fr", late)
	write(t, dir, "local", "wildcard_.b.fr", late)

	if i, ok := Read(dir, "a.fr", true); !ok || !i.NotAfter.Equal(soon) || i.Issuer != "CA local" || i.Written.IsZero() {
		t.Fatal(i, ok)
	}
	if i, ok := Read(dir, "a.fr", false); !ok || !i.NotAfter.Equal(late) {
		t.Fatal(i, ok)
	}
	if _, ok := Read(dir, "*.b.fr", true); !ok {
		t.Fatal("joker introuvable")
	}
	if _, ok := Read(dir, "c.fr", true); ok {
		t.Fatal("certificat inventé")
	}
}

// TestReadStaysInDirectory : un nom ne désigne jamais un fichier hors du dossier.
func TestReadStaysInDirectory(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "certificates")
	write(t, base, "dehors", "x", time.Now().Add(time.Hour))
	if err := os.MkdirAll(filepath.Join(dir, "local"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../../dehors/x", "..", "a/b", ""} {
		if _, ok := Read(dir, name, true); ok {
			t.Errorf("%q lu", name)
		}
	}
}
