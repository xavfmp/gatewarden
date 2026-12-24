package certs

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"time"

	"gatewarden/internal/host"
)

// Parsed décrit un certificat importé.
type Parsed struct {
	Names     []string // noms couverts, en minuscules
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	CertPEM   string // certificat du site puis ses intermédiaires, sans autre texte
	KeyPEM    string // vide pour Describe
}

// Covers dit si le certificat vaut pour domain. Un joker vaut une seule
// étiquette ; un hôte joker exige le même joker.
func (p Parsed) Covers(domain string) bool {
	return slices.ContainsFunc(p.Names, func(name string) bool { return host.Covers(name, domain) })
}

// Parse vérifie un certificat et sa clé au format PEM, tels que collés par
// l'utilisateur : la chaîne peut être dans le désordre. code est une clé de
// traduction, vide si tout va bien.
func Parse(certPEM, keyPEM string, now time.Time) (p Parsed, code string) {
	chain, err := parseChain(certPEM)
	if err != nil {
		return p, "invalid_certificate"
	}
	key, block, code := parseKey(keyPEM)
	if code != "" {
		return p, code
	}
	// Le certificat du site est celui de la clé ; les autres le relient à
	// l'autorité, chacun signé par le suivant.
	// Après un renouvellement sans nouvelle clé, plusieurs conviennent : le plus
	// durable est le bon.
	var leaf *x509.Certificate
	for _, c := range chain {
		if samePublicKey(c, key) && (leaf == nil || c.NotAfter.After(leaf.NotAfter)) {
			leaf = c
		}
	}
	switch {
	case leaf == nil:
		return p, "key_mismatch"
	case !now.Before(leaf.NotAfter):
		return p, "certificate_expired"
	case now.Before(leaf.NotBefore):
		return p, "certificate_not_yet_valid"
	case len(leaf.DNSNames) == 0:
		// Les navigateurs ignorent le nom du sujet (CN).
		return p, "certificate_no_names"
	}
	p = describe(leaf)
	p.CertPEM, p.KeyPEM = encodeChain(leaf, chain), string(pem.EncodeToMemory(block))
	// Dernier mot à la bibliothèque TLS, la même que celle de Caddy.
	if _, err := tls.X509KeyPair([]byte(p.CertPEM), []byte(p.KeyPEM)); err != nil {
		return Parsed{}, "invalid_key"
	}
	return p, ""
}

// Describe décrit un certificat enregistré par Parse, même expiré depuis.
func Describe(certPEM string) (Parsed, error) {
	chain, err := parseChain(certPEM)
	if err != nil {
		return Parsed{}, err
	}
	p := describe(chain[0])
	p.CertPEM = certPEM
	return p, nil
}

// describe relève ce qu'on affiche d'un certificat.
func describe(c *x509.Certificate) Parsed {
	p := Parsed{NotBefore: c.NotBefore, NotAfter: c.NotAfter, Names: []string{}}
	p.Issuer = cmp.Or(c.Issuer.CommonName, strings.Join(c.Issuer.Organization, ", "))
	for _, name := range c.DNSNames {
		p.Names = append(p.Names, strings.ToLower(name))
	}
	return p
}

// clean retire ce qu'un copier-coller ajoute autour des lignes : retraits, fins de
// ligne Windows, marque d'ordre des octets. Le décodeur PEM ne les tolère pas.
func clean(text string) []byte {
	lines := strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSpace(line)
	}
	return []byte(strings.Join(lines, "\n"))
}

// parseChain lit les certificats d'un texte PEM et ignore le reste.
func parseChain(text string) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	for rest := clean(text); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, errors.New("aucun certificat")
	}
	return chain, nil
}

// encodeChain remet la chaîne en ordre depuis leaf ; un certificat qui ne la
// prolonge pas est écarté.
func encodeChain(leaf *x509.Certificate, all []*x509.Certificate) string {
	var out bytes.Buffer
	rest := slices.Clone(all)
	for current := leaf; ; {
		pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: current.Raw}) // un tampon n'échoue pas
		rest = slices.DeleteFunc(rest, current.Equal)
		i := slices.IndexFunc(rest, func(c *x509.Certificate) bool {
			return bytes.Equal(c.RawSubject, current.RawIssuer) && current.CheckSignatureFrom(c) == nil
		})
		if i < 0 {
			return out.String()
		}
		current = rest[i]
	}
}

// parseKey lit la première clé privée d'un texte PEM : PKCS#8, PKCS#1 ou SEC1.
func parseKey(text string) (crypto.Signer, *pem.Block, string) {
	for rest := clean(text); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, nil, "invalid_key"
		}
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			continue // paramètres de courbe, certificat
		}
		if block.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
			return nil, nil, "key_encrypted"
		}
		var key any
		var err error
		switch block.Type {
		case "RSA PRIVATE KEY":
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		default:
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		}
		signer, ok := key.(crypto.Signer)
		if err != nil || !ok {
			return nil, nil, "invalid_key"
		}
		return signer, &pem.Block{Type: block.Type, Bytes: block.Bytes}, ""
	}
}

// samePublicKey dit si la clé est celle du certificat.
func samePublicKey(c *x509.Certificate, key crypto.Signer) bool {
	public, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	return ok && public.Equal(key.Public())
}
