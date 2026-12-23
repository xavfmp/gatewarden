package certs

import (
	"strings"
	"testing"
)

// obtain et renew sont des lignes observées de Caddy.
const (
	obtain = `{"level":"error","ts":1798061037.8832421,"logger":"tls.obtain","msg":"could not get certificate from issuer","identifier":"b.test","issuer":"x","error":"connection refused"}` + "\n"
	other  = `{"level":"error","ts":1798061049.2,"logger":"tls.obtain","msg":"unable to unlock","identifier":"c.test","error":"x"}` + "\n"
)

// TestCollector : seules les obtentions ratées sont retenues, même coupées entre
// deux écritures.
func TestCollector(t *testing.T) {
	c := NewCollector()
	all := "texte libre\n" + obtain + other
	for _, chunk := range []string{all[:40], all[40:41], all[41:]} {
		if n, err := c.Write([]byte(chunk)); n != len(chunk) || err != nil {
			t.Fatal(n, err)
		}
	}
	msg, at, ok := c.Error("b.test", false)
	if !ok || msg != "connection refused" || at.Unix() != 1798061037 {
		t.Fatal(msg, at, ok)
	}
	if _, _, ok := c.Error("c.test", false); ok {
		t.Fatal("autre message retenu")
	}
}

// TestCollectorBounds : message borné, ligne sans fin abandonnée.
func TestCollectorBounds(t *testing.T) {
	c := NewCollector()
	c.Write([]byte(strings.Repeat("x", 1<<20)))
	c.Write([]byte("\n" + strings.Replace(obtain, "connection refused", strings.Repeat("é", 900), 1)))
	msg, _, ok := c.Error("b.test", false)
	if !ok || len([]rune(msg)) > 500 {
		t.Fatal(ok, len([]rune(msg)))
	}
	if len(c.partial) > maxLine {
		t.Fatal(len(c.partial))
	}
}

// TestCollectorPerIssuer : un échec ACME ne concerne pas le certificat interne,
// et inversement.
func TestCollectorPerIssuer(t *testing.T) {
	c := NewCollector()
	c.Write([]byte(obtain))
	c.Write([]byte(strings.NewReplacer(`"issuer":"x"`, `"issuer":"local"`, "b.test", "d.test").Replace(obtain)))
	_, _, internal := c.Error("b.test", true)
	_, _, acme := c.Error("d.test", false)
	if _, _, ok := c.Error("d.test", true); !ok || internal || acme {
		t.Fatal(ok, internal, acme)
	}
}
