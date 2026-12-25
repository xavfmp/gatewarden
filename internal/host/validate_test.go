package host

import (
	"reflect"
	"testing"
)

// valid renvoie un hôte correct que les tests dérèglent champ par champ.
func valid() Host {
	return Host{Kind: KindProxy, Security: DefaultSecurity(), Log: LogFull, Domains: []string{"exemple.fr"}, Scheme: "http", TargetHost: "app", TargetPort: 8080, TLS: TLSACME, Enabled: true}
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
	ok := map[string]func(*Host){
		"défaut":             func(h *Host) {},
		"cible IPv4":         func(h *Host) { h.TargetHost = "192.168.1.5" },
		"cible IPv6":         func(h *Host) { h.TargetHost = "fd00::1" },
		"wildcard interne":   func(h *Host) { h.Domains = []string{"*.exemple.fr"}; h.TLS = TLSInternal },
		"sans TLS":           func(h *Host) { h.TLS = TLSNone },
		"nom avec tiret bas": func(h *Host) { h.TargetHost = "mon_app" },
	}
	for name, change := range ok {
		h := valid()
		change(&h)
		if errs := h.Validate(); len(errs) != 0 {
			t.Errorf("%s : refusé %v", name, errs)
		}
	}
	domain := func(d ...string) func(*Host) { return func(h *Host) { h.Domains = d } }
	bad := []struct {
		name        string
		change      func(*Host)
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
		{"schéma", func(h *Host) { h.Scheme = "ftp" }, "scheme", "invalid"},
		{"cible vide", func(h *Host) { h.TargetHost = "" }, "targetHost", "invalid_target"},
		{"cible avec chemin", func(h *Host) { h.TargetHost = "app/x" }, "targetHost", "invalid_target"},
		{"cible avec port", func(h *Host) { h.TargetHost = "app:80" }, "targetHost", "invalid_target"},
		{"cible à accolades", func(h *Host) { h.TargetHost = "{env.SECRET}" }, "targetHost", "invalid_target"},
		{"port 0", func(h *Host) { h.TargetPort = 0 }, "targetPort", "invalid_port"},
		{"port 65536", func(h *Host) { h.TargetPort = 65536 }, "targetPort", "invalid_port"},
		{"mode TLS", func(h *Host) { h.TLS = "x" }, "tls", "invalid"},
		{"forcer HTTPS sans TLS", func(h *Host) { h.TLS = TLSNone; h.ForceHTTPS = true }, "forceHttps", "needs_tls"},
		{"HSTS sans TLS", func(h *Host) { h.TLS = TLSNone; h.HSTS = true }, "hsts", "needs_tls"},
		{"HTTP/3 sans TLS", func(h *Host) { h.TLS = TLSNone; h.HTTP3 = true }, "http3", "needs_tls"},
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
	h := Host{Kind: KindProxy, Domains: []string{"*.a.fr"}, Scheme: "http", TargetHost: "app", TargetPort: 80, TLS: TLSACME, DNSAccountID: &account, Security: DefaultSecurity(), Log: LogFull}
	if errs := h.Validate(); len(errs) != 0 {
		t.Fatal(errs)
	}
	h.TLS, h.Domains = TLSInternal, []string{"a.fr"}
	if errs := h.Validate(); len(errs) != 1 || errs[0] != (FieldError{"dnsAccountId", "dns_needs_acme"}) {
		t.Fatal(errs)
	}
}

// redirect renvoie une redirection de exemple.fr vers url.
func redirect(url string, keepPath bool) Host {
	return Host{Kind: KindRedirect, Domains: []string{"exemple.fr", "*.joker.fr"}, TLS: TLSInternal,
		RedirectURL: url, RedirectCode: 301, KeepPath: keepPath, Enabled: true, Log: LogFull}
}

// TestRedirectValidation : URL absolue sans identifiants ni variable de Caddy, et
// jamais vers soi-même.
func TestRedirectValidation(t *testing.T) {
	for _, c := range []struct {
		url      string
		keepPath bool
		code     string
	}{
		{"https://b.fr", true, ""},
		{"https://b.fr/", true, ""},
		{"http://b.fr:8080/x", true, ""},
		{"https://b.fr/x?y=1", false, ""},
		{" https://B.fr ", false, ""},
		{"https://192.0.2.1/", false, ""},
		{"https://[2001:db8::1]:8443/", false, ""},
		{"https://exemple.fr:8443/", true, ""}, // autre port : autre service
		{"https://a.b.joker.fr", false, ""},    // un joker vaut une seule étiquette
		{"", false, "invalid_url"},
		{"b.fr", false, "invalid_url"},
		{"ftp://b.fr", false, "invalid_url"},
		{"//b.fr", false, "invalid_url"},
		{"https://", false, "invalid_url"},
		{"https:b.fr", false, "invalid_url"},
		{"https://u:p@b.fr", false, "invalid_url"},
		{"https://b.fr:99999", false, "invalid_url"},
		{"https://a b.fr", false, "invalid_url"},
		{"https://b.fr/{env.SECRET}", false, "invalid_url"},
		{"https://b.fr/x}", false, "invalid_url"},
		{"https://b.fr/\r\nX: y", false, "invalid_url"},
		{"https://b.fr/#x", false, "invalid_url"},
		{"https://b.fr/?x=1", true, "invalid_url"},
		{"https://exemple.fr/x", false, "redirect_loop"},
		{"http://EXEMPLE.fr.:80", false, "redirect_loop"},
		{"https://exemple.fr:443", true, "redirect_loop"},
		{"https://a.joker.fr", false, ""}, // « a » peut être un hôte à part : voir WildcardTarget
	} {
		h := redirect(c.url, c.keepPath)
		h.Normalize()
		var want []FieldError
		if c.code != "" {
			want = []FieldError{{"redirectUrl", c.code}}
		}
		if got := h.Validate(); !reflect.DeepEqual(got, want) {
			t.Errorf("%q : %v, attendu %v", c.url, got, want)
		}
	}
	h := redirect("https://été.fr/à", false)
	h.Normalize()
	if h.RedirectURL != "https://xn--t-9fab.fr/%C3%A0" {
		t.Error(h.RedirectURL)
	}
	for code, ok := range map[int]bool{301: true, 302: true, 307: true, 308: true, 0: false, 200: false, 303: false} {
		h := redirect("https://b.fr", false)
		h.RedirectCode = code
		if got := h.Validate(); (len(got) == 0) != ok {
			t.Errorf("code %d : %v", code, got)
		}
	}
}

// TestLogLevel : complet par défaut, gardé pour toutes les variantes.
func TestLogLevel(t *testing.T) {
	for given, want := range map[LogLevel]LogLevel{"": LogFull, LogFull: LogFull, LogStats: LogStats, LogOff: LogOff, LogValues: LogValues} {
		h := redirect("https://b.fr", false)
		h.Log = given
		if h.Normalize(); h.Log != want || h.Validate() != nil {
			t.Errorf("%q : %q %v", given, h.Log, h.Validate())
		}
	}
	h := Host{Kind: KindPortal, Log: LogValues}
	if h.Normalize(); h.Log != LogFull {
		t.Error("valeurs gardées pour le portail")
	}
	h = valid()
	h.Log = "x"
	if h.Normalize(); !reflect.DeepEqual(h.Validate(), []FieldError{{"log", "invalid"}}) {
		t.Error(h.Validate())
	}
}

// TestKindsIgnoreTarget : une redirection ou un 404 n'exige pas de cible, et les
// champs étrangers à la variante sont vidés.
func TestKindsIgnoreTarget(t *testing.T) {
	full := Host{Domains: []string{"exemple.fr"}, Scheme: "https", TargetHost: "app", TargetPort: 80, SkipTargetVerify: true,
		TLS: TLSInternal, RedirectURL: "https://b.fr", RedirectCode: 301, KeepPath: true}
	base := Host{Domains: []string{"exemple.fr"}, TLS: TLSInternal, Security: DefaultSecurity(), Protection: DefaultProtection(), Log: LogFull}
	proxy, redirect, notFound := full, full, full
	redirect.Kind, notFound.Kind = KindRedirect, KindNotFound
	want := base
	want.Kind, want.Scheme, want.TargetHost, want.TargetPort, want.SkipTargetVerify = KindProxy, "https", "app", 80, true
	if proxy.Normalize(); !reflect.DeepEqual(proxy, want) || proxy.Validate() != nil {
		t.Errorf("%+v %v", proxy, proxy.Validate())
	}
	want = base
	want.Kind, want.RedirectURL, want.RedirectCode, want.KeepPath = KindRedirect, "https://b.fr", 301, true
	if redirect.Normalize(); !reflect.DeepEqual(redirect, want) || redirect.Validate() != nil {
		t.Errorf("%+v %v", redirect, redirect.Validate())
	}
	want = base
	want.Kind = KindNotFound
	if notFound.Normalize(); !reflect.DeepEqual(notFound, want) || notFound.Validate() != nil {
		t.Errorf("%+v %v", notFound, notFound.Validate())
	}
	base.Kind = "x"
	if got := base.Validate(); !reflect.DeepEqual(got, []FieldError{{"kind", "invalid"}}) {
		t.Error(got)
	}
}

// TestCustomCertificate : le mode importé exige un certificat ; les autres modes
// n'en gardent pas. Les jokers sont permis.
func TestCustomCertificate(t *testing.T) {
	id := int64(3)
	h := valid()
	h.TLS, h.Domains = TLSCustom, []string{"*.a.fr"}
	h.Normalize()
	if got := h.Validate(); !reflect.DeepEqual(got, []FieldError{{"certificateId", "certificate_required"}}) {
		t.Fatal(got)
	}
	h.CertificateID, h.HSTS, h.HTTP3, h.ForceHTTPS = &id, true, true, true
	h.Normalize()
	if got := h.Validate(); got != nil || h.CertificateID == nil {
		t.Fatal(got)
	}
	h.TLS = TLSInternal
	if h.Normalize(); h.CertificateID != nil {
		t.Fatal("certificat gardé")
	}
}

// TestWildcardTarget : une adresse couverte par un joker seulement ne boucle que
// si aucun autre hôte ne déclare ce nom ; l'appelant doit alors vérifier.
func TestWildcardTarget(t *testing.T) {
	for url, want := range map[string]string{
		"https://a.joker.fr/x": "a.joker.fr", "https://a.joker.fr:8443": "", "https://b.fr": "", "https://a.b.joker.fr": "",
	} {
		if got := redirect(url, false).WildcardTarget(); got != want {
			t.Errorf("%s : %q", url, got)
		}
	}
	proxy := valid()
	proxy.RedirectURL = "https://a.exemple.fr"
	if got := proxy.WildcardTarget(); got != "" {
		t.Error(got)
	}
}
