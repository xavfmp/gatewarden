// Package certstest fabrique des certificats pour les tests.
package certstest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// Pair est un certificat et sa clé, prêts à en signer d'autres.
type Pair struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// PEM renvoie le certificat au format PEM.
func (p Pair) PEM() string { return Block("CERTIFICATE", p.Cert.Raw) }

// KeyPEM renvoie la clé en PKCS#8.
func (p Pair) KeyPEM(t testing.TB) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(p.Key)
	if err != nil {
		t.Fatal(err)
	}
	return Block("PRIVATE KEY", der)
}

// Block encode der dans un bloc PEM.
func Block(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

// NewKey tire une clé ECDSA P-256.
func NewKey(t testing.TB) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// Issue crée un certificat pour names, de clé key, valable 90 jours jusqu'à
// notAfter. parent le signe ; nil : autosigné. cn est le nom de son sujet.
func Issue(t testing.TB, parent *Pair, key crypto.Signer, cn string, notAfter time.Time, names ...string) Pair {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: cn}, DNSNames: names,
		NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter,
		IsCA: len(names) == 0, BasicConstraintsValid: true}
	signer, by := tpl, key
	if parent != nil {
		signer, by = parent.Cert, parent.Key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, key.Public(), by)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return Pair{Cert: cert, Key: key}
}

// Simple renvoie un certificat autosigné pour names et sa clé, au format PEM.
func Simple(t testing.TB, notAfter time.Time, names ...string) (cert, key string) {
	t.Helper()
	p := Issue(t, nil, NewKey(t), "Autorité de test", notAfter, names...)
	return p.PEM(), p.KeyPEM(t)
}
