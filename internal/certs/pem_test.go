package certs

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"reflect"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/certs/certstest"
)

// TestParse : formats de clé acceptés, et un code précis par problème.
func TestParse(t *testing.T) {
	now := time.Now()
	end := now.Add(60 * 24 * time.Hour).Truncate(time.Second).UTC()
	root := certstest.Issue(t, nil, certstest.NewKey(t), "Racine", end)
	middle := certstest.Issue(t, &root, certstest.NewKey(t), "Intermédiaire", end)
	leaf := certstest.Issue(t, &middle, certstest.NewKey(t), "site", end, "A.fr", "*.a.fr")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaLeaf := certstest.Issue(t, nil, rsaKey, "rsa", end, "b.fr")
	expired := certstest.Issue(t, nil, certstest.NewKey(t), "vieux", now.Add(-time.Hour), "c.fr")
	sec1, _ := x509.MarshalECPrivateKey(leaf.Key.(*ecdsa.PrivateKey))
	other := certstest.Issue(t, nil, certstest.NewKey(t), "autre", end, "d.fr")
	previous := certstest.Issue(t, &middle, leaf.Key, "site", now.Add(-time.Hour), "a.fr") // même clé, expiré
	noNames := certstest.Issue(t, nil, certstest.NewKey(t), "sans-nom.fr", end)
	future := certstest.Issue(t, nil, certstest.NewKey(t), "futur", now.Add(100*24*time.Hour), "e.fr")
	indent := func(s string) string { return "\ufeff  " + strings.ReplaceAll(s, "\n", "\r\n  \t") }
	full := leaf.PEM() + middle.PEM() + root.PEM()

	for name, tc := range map[string]struct{ cert, key, code string }{
		"PKCS#8":                   {leaf.PEM(), leaf.KeyPEM(t), ""},
		"SEC1":                     {leaf.PEM(), certstest.Block("EC PARAMETERS", []byte{6, 0}) + certstest.Block("EC PRIVATE KEY", sec1), ""},
		"RSA PKCS#1":               {rsaLeaf.PEM(), certstest.Block("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey)), ""},
		"chaîne":                   {full, leaf.KeyPEM(t), ""},
		"texte autour":             {"Bag Attributes\n" + full, "\r\n" + leaf.KeyPEM(t) + "\n", ""},
		"désordre":                 {root.PEM() + middle.PEM() + leaf.PEM(), leaf.KeyPEM(t), ""},
		"clé collée avec":          {leaf.KeyPEM(t) + full, leaf.KeyPEM(t), ""},
		"texte quelconque":         {"bonjour", leaf.KeyPEM(t), "invalid_certificate"},
		"vide":                     {"", leaf.KeyPEM(t), "invalid_certificate"},
		"certificat abîmé":         {certstest.Block("CERTIFICATE", []byte("x")), leaf.KeyPEM(t), "invalid_certificate"},
		"clé absente":              {leaf.PEM(), "x", "invalid_key"},
		"clé abîmée":               {leaf.PEM(), certstest.Block("PRIVATE KEY", []byte("x")), "invalid_key"},
		"clé d'un autre":           {leaf.PEM(), other.KeyPEM(t), "key_mismatch"},
		"clé chiffrée PKCS#8":      {leaf.PEM(), certstest.Block("ENCRYPTED PRIVATE KEY", []byte("x")), "key_encrypted"},
		"clé chiffrée historique":  {leaf.PEM(), "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\neA==\n-----END RSA PRIVATE KEY-----\n", "key_encrypted"},
		"renouvelé avec sa clé":    {previous.PEM() + full, leaf.KeyPEM(t), ""},
		"indenté":                  {indent(full), indent(leaf.KeyPEM(t)), ""},
		"sans nom DNS":             {noNames.PEM(), noNames.KeyPEM(t), "certificate_no_names"},
		"pas encore valable":       {future.PEM(), future.KeyPEM(t), "certificate_not_yet_valid"},
		"expiré":                   {expired.PEM(), expired.KeyPEM(t), "certificate_expired"},
		"seulement la chaîne haut": {middle.PEM() + root.PEM(), leaf.KeyPEM(t), "key_mismatch"},
	} {
		if _, code := Parse(tc.cert, tc.key, now); code != tc.code {
			t.Errorf("%s : %q, attendu %q", name, code, tc.code)
		}
	}

	p, _ := Parse(leaf.KeyPEM(t)+root.PEM()+other.PEM()+middle.PEM()+leaf.PEM(), leaf.KeyPEM(t), now)
	if p.CertPEM != full || strings.Contains(p.CertPEM, "PRIVATE") || p.KeyPEM != leaf.KeyPEM(t) {
		t.Errorf("chaîne non remise en ordre :\n%s", p.CertPEM)
	}
	if !reflect.DeepEqual(p.Names, []string{"a.fr", "*.a.fr"}) || p.Issuer != "Intermédiaire" || !p.NotAfter.Equal(end) {
		t.Errorf("%+v", p)
	}
	if p, _ := Parse(indent(previous.PEM()+full), leaf.KeyPEM(t), now); p.CertPEM != full {
		t.Errorf("mauvais certificat retenu :\n%s", p.CertPEM)
	}
	// Relu sans la clé, un certificat enregistré se décrit de la même façon.
	d, err := Describe(p.CertPEM)
	if err != nil || !reflect.DeepEqual(d.Names, p.Names) || !d.NotAfter.Equal(end) || d.Issuer != p.Issuer {
		t.Errorf("%+v %v", d, err)
	}
}

// TestCovers : un joker vaut une seule étiquette, et un hôte joker exige le même.
func TestCovers(t *testing.T) {
	p := Parsed{Names: []string{"a.fr", "*.b.fr"}}
	for domain, want := range map[string]bool{
		"a.fr": true, "x.a.fr": false, "*.a.fr": false, "b.fr": false, "x.b.fr": true, "x.y.b.fr": false, "*.b.fr": true,
	} {
		if p.Covers(domain) != want {
			t.Errorf("%s : %v", domain, !want)
		}
	}
}
