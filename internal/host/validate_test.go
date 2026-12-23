package host

import (
	"reflect"
	"testing"
)

// valid renvoie un hôte correct que les tests dérèglent champ par champ.
func valid() ProxyHost {
	return ProxyHost{Domains: []string{"exemple.fr"}, Scheme: "http", TargetHost: "app", TargetPort: 8080, TLS: TLSACME, Enabled: true}
}

// TestNormalize : casse, espaces, point final et noms internationaux.
func TestNormalize(t *testing.T) {
	h := valid()
	h.Domains = []string{" Exemple.FR. ", "Été.fr"}
	h.TargetHost = "  app  "
	h.Normalize()
	want := []string{"exemple.fr", "xn--t-9fab.fr"}
	if !reflect.DeepEqual(h.Domains, want) || h.TargetHost != "app" {
		t.Fatalf("%q %q", h.Domains, h.TargetHost)
	}
}

// TestValidate : chaque saisie fautive donne le champ et le code attendus.
func TestValidate(t *testing.T) {
	ok := map[string]func(*ProxyHost){
		"défaut":             func(h *ProxyHost) {},
		"cible IPv4":         func(h *ProxyHost) { h.TargetHost = "192.168.1.5" },
		"cible IPv6":         func(h *ProxyHost) { h.TargetHost = "fd00::1" },
		"wildcard interne":   func(h *ProxyHost) { h.Domains = []string{"*.exemple.fr"}; h.TLS = TLSInternal },
		"sans TLS":           func(h *ProxyHost) { h.TLS = TLSNone },
		"nom avec tiret bas": func(h *ProxyHost) { h.TargetHost = "mon_app" },
	}
	for name, change := range ok {
		h := valid()
		change(&h)
		if errs := h.Validate(); len(errs) != 0 {
			t.Errorf("%s : refusé %v", name, errs)
		}
	}
	domain := func(d ...string) func(*ProxyHost) { return func(h *ProxyHost) { h.Domains = d } }
	bad := []struct {
		name        string
		change      func(*ProxyHost)
		field, code string
	}{
		{"aucun domaine", domain(), "domains", "required"},
		{"domaine vide", domain(""), "domains", "invalid_domain"},
		{"espace", domain("a b.fr"), "domains", "invalid_domain"},
		{"URL", domain("http://x.fr"), "domains", "invalid_domain"},
		{"port", domain("x.fr:80"), "domains", "invalid_domain"},
		{"étoile au milieu", domain("a.*.fr"), "domains", "invalid_domain"},
		{"doublon", domain("x.fr", "x.fr"), "domains", "duplicate_domain"},
		{"wildcard ACME", domain("*.x.fr"), "domains", "wildcard_needs_dns"},
		{"schéma", func(h *ProxyHost) { h.Scheme = "ftp" }, "scheme", "invalid"},
		{"cible vide", func(h *ProxyHost) { h.TargetHost = "" }, "targetHost", "invalid_target"},
		{"cible avec chemin", func(h *ProxyHost) { h.TargetHost = "app/x" }, "targetHost", "invalid_target"},
		{"cible avec port", func(h *ProxyHost) { h.TargetHost = "app:80" }, "targetHost", "invalid_target"},
		{"cible à accolades", func(h *ProxyHost) { h.TargetHost = "{env.SECRET}" }, "targetHost", "invalid_target"},
		{"port 0", func(h *ProxyHost) { h.TargetPort = 0 }, "targetPort", "invalid_port"},
		{"port 65536", func(h *ProxyHost) { h.TargetPort = 65536 }, "targetPort", "invalid_port"},
		{"mode TLS", func(h *ProxyHost) { h.TLS = "x" }, "tls", "invalid"},
		{"forcer HTTPS sans TLS", func(h *ProxyHost) { h.TLS = TLSNone; h.ForceHTTPS = true }, "forceHttps", "needs_tls"},
		{"HSTS sans TLS", func(h *ProxyHost) { h.TLS = TLSNone; h.HSTS = true }, "hsts", "needs_tls"},
		{"HTTP/3 sans TLS", func(h *ProxyHost) { h.TLS = TLSNone; h.HTTP3 = true }, "http3", "needs_tls"},
	}
	for _, c := range bad {
		h := valid()
		c.change(&h)
		h.Normalize()
		want := []FieldError{{c.field, c.code}}
		if got := h.Validate(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s : %v, attendu %v", c.name, got, want)
		}
	}
}

// TestDNSChallenge : DNS-01 exige Let's Encrypt, et permet les jokers.
func TestDNSChallenge(t *testing.T) {
	account := int64(1)
	h := ProxyHost{Domains: []string{"*.a.fr"}, Scheme: "http", TargetHost: "app", TargetPort: 80, TLS: TLSACME, DNSAccountID: &account}
	if errs := h.Validate(); len(errs) != 0 {
		t.Fatal(errs)
	}
	h.TLS, h.Domains = TLSInternal, []string{"a.fr"}
	if errs := h.Validate(); len(errs) != 1 || errs[0] != (FieldError{"dnsAccountId", "dns_needs_acme"}) {
		t.Fatal(errs)
	}
}
