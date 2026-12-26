package caddycfg

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/certs/certstest"
	"gatewarden/internal/host"
	"gatewarden/internal/stream"
)

// opts sont les options communes des tests.
var opts = Options{AdminSocket: "/run/gatewarden/caddy.sock", DataDir: "/data"}

// h renvoie un hôte activé en certificat interne, modifié par change.
func h(id int64, domain string, change ...func(*host.Host)) host.Host {
	p := host.Host{ID: id, Kind: host.KindProxy, Domains: []string{domain}, Scheme: "http", TargetHost: "app", TargetPort: 8080, TLS: host.TLSInternal, HTTP3: true, Enabled: true}
	for _, c := range change {
		c(&p)
	}
	return p
}

// built génère la configuration et renvoie, en texte, la partie désignée par path.
func built(t *testing.T, o Options, hosts []host.Host, path ...string) string {
	t.Helper()
	data, err := Build(hosts, nil, o)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	for _, key := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		v = m[key]
	}
	out, _ := json.Marshal(v)
	return string(out)
}

// has exige que s contienne chaque fragment ; lacks qu'il n'en contienne aucun.
func has(t *testing.T, s string, fragments ...string) {
	t.Helper()
	for _, f := range fragments {
		if !strings.Contains(s, f) {
			t.Errorf("absent : %s\ndans : %s", f, s)
		}
	}
}

// lacks exige l'absence de chaque fragment.
func lacks(t *testing.T, s string, fragments ...string) {
	t.Helper()
	for _, f := range fragments {
		if strings.Contains(s, f) {
			t.Errorf("présent : %s\ndans : %s", f, s)
		}
	}
}

// https et plain désignent les deux serveurs.
var (
	https = []string{"apps", "http", "servers", "https"}
	plain = []string{"apps", "http", "servers", "http"}
)

// TestEmpty : sans hôte, l'administration passe par la socket et tout est 404.
func TestEmpty(t *testing.T) {
	has(t, built(t, opts, nil), `"listen":"unix//run/gatewarden/caddy.sock"`, `"root":"/data/caddy"`, `"install_trust":false`)
	has(t, built(t, opts, nil, plain...), `"status_code":404`)
	lacks(t, built(t, opts, nil, "apps", "tls"), `"subjects"`, `"policies"`)
}

// TestProxyDefaults : les réglages imposés par la phase 0.
func TestProxyDefaults(t *testing.T) {
	s := built(t, opts, []host.Host{h(1, "a.fr")}, https...)
	has(t, s, `"dial":"app:8080"`, `"stream_close_delay":"24h"`, `"max_idle_conns_per_host":256`,
		`"protocol_min":"tls1.2"`, `"protocols":["h1","h2","h3"]`, `"disable_redirects":true`, `"host":["a.fr"]`, `"status_code":404`)
	lacks(t, s, `Strict-Transport-Security`, `Alt-Svc`, `insecure_skip_verify`)
}

// TestHTTP3PerHost : un hôte sans HTTP/3 ne l'annonce pas ; sans aucun hôte qui
// le demande, le serveur ne l'ouvre pas.
func TestHTTP3PerHost(t *testing.T) {
	off := h(2, "b.fr", func(p *host.Host) { p.HTTP3 = false })
	has(t, built(t, opts, []host.Host{h(1, "a.fr"), off}, https...), `"h3"`, `"delete":["Alt-Svc"]`)
	lacks(t, built(t, opts, []host.Host{off}, https...), `"h3"`)
}

// TestPlainHTTPHost : un hôte sans TLS n'est que sur le port 80, sans certificat.
func TestPlainHTTPHost(t *testing.T) {
	hosts := []host.Host{h(1, "a.fr", func(p *host.Host) { p.TLS = host.TLSNone; p.HTTP3 = false })}
	lacks(t, built(t, opts, hosts, https...), `a.fr`)
	lacks(t, built(t, opts, hosts, "apps", "tls"), `a.fr`)
	has(t, built(t, opts, hosts, plain...), `"host":["a.fr"]`, `"dial":"app:8080"`)
}

// TestForceHTTPS : redirection 308 sur le port 80 ; sinon le port 80 sert aussi.
func TestForceHTTPS(t *testing.T) {
	forced := h(1, "a.fr", func(p *host.Host) { p.ForceHTTPS = true })
	s := built(t, opts, []host.Host{forced}, plain...)
	has(t, s, `"status_code":308`, `https://{http.request.host}{http.request.uri}`)
	lacks(t, s, `"dial"`)
	has(t, built(t, opts, []host.Host{h(1, "a.fr")}, plain...), `"dial":"app:8080"`)
}

// TestHSTS : l'en-tête est posé sur la réponse HTTPS seulement.
func TestHSTS(t *testing.T) {
	hosts := []host.Host{h(1, "a.fr", func(p *host.Host) { p.HSTS = true })}
	has(t, built(t, opts, hosts, https...), `"Strict-Transport-Security":["max-age=31536000"]`)
	lacks(t, built(t, opts, hosts, plain...), `Strict-Transport-Security`)
}

// TestHTTPSTarget : cible en TLS, avec ou sans vérification ; cible IPv6.
func TestHTTPSTarget(t *testing.T) {
	secure := func(p *host.Host) { p.Scheme = "https"; p.TargetHost = "fd00::1" }
	s := built(t, opts, []host.Host{h(1, "a.fr", secure)}, https...)
	has(t, s, `"dial":"[fd00::1]:8080"`, `"tls":{}`)
	s = built(t, opts, []host.Host{h(1, "a.fr", secure, func(p *host.Host) { p.SkipTargetVerify = true })}, https...)
	has(t, s, `"insecure_skip_verify":true`)
}

// TestIssuers : une politique d'émission par mode, avec les réglages ACME.
func TestIssuers(t *testing.T) {
	o := opts
	o.ACMEEmail, o.ACMECA, o.ACMECARoot = "a@b.fr", "https://ca.test/dir", "/certs/ca.pem"
	s := built(t, o, []host.Host{h(1, "a.fr", func(p *host.Host) { p.TLS = host.TLSACME }), h(2, "b.fr")}, "apps", "tls")
	has(t, s, `"subjects":["a.fr"]`, `"module":"acme"`, `"email":"a@b.fr"`, `"ca":"https://ca.test/dir"`,
		`"trusted_roots_pem_files":["/certs/ca.pem"]`, `"subjects":["b.fr"]`, `"module":"internal"`)
}

// TestDisabledHostAbsent : un hôte désactivé ne figure nulle part.
func TestDisabledHostAbsent(t *testing.T) {
	lacks(t, built(t, opts, []host.Host{h(1, "a.fr", func(p *host.Host) { p.Enabled = false })}), `a.fr`)
}

// TestDeterministic : l'ordre d'entrée ne change pas le résultat.
func TestDeterministic(t *testing.T) {
	a, _ := Build([]host.Host{h(1, "a.fr"), h(2, "b.fr")}, nil, opts)
	b, _ := Build([]host.Host{h(2, "b.fr"), h(1, "a.fr")}, nil, opts)
	if !bytes.Equal(a, b) {
		t.Fatal("sorties différentes")
	}
}

// TestCaddyAcceptsConfig : le vrai Caddy valide un jeu complet.
func TestCaddyAcceptsConfig(t *testing.T) {
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Fatal("le binaire caddy est requis : lancer sh scripts/test.sh")
	}
	dir := t.TempDir()
	o := Options{AdminSocket: filepath.Join(dir, "admin.sock"), DataDir: dir, ACMEEmail: "a@b.fr", Certificates: map[int64]Certificate{}}
	for id, end := range map[int64]time.Time{1: time.Now().Add(time.Hour), 2: time.Now().Add(-time.Hour)} { // 2 : expiré depuis l'import
		cert, key := certstest.Simple(t, end, "*.f.fr")
		o.Certificates[id] = Certificate{CertPEM: cert, KeyPEM: key, Names: []string{"*.f.fr"}}
	}
	data, err := Build([]host.Host{
		h(1, "a.fr", func(p *host.Host) { p.TLS = host.TLSACME; p.HSTS = true; p.ForceHTTPS = true }),
		h(2, "*.b.fr", func(p *host.Host) { p.Scheme = "https"; p.SkipTargetVerify = true; p.HTTP3 = false }),
		h(3, "c.fr", func(p *host.Host) { p.TLS = host.TLSNone; p.HTTP3 = false }),
		h(4, "d.fr", redirectTo("https://a.fr/x/", true)),
		h(5, "e.fr", func(p *host.Host) { p.Kind = host.KindNotFound }),
		h(6, "*.f.fr", custom(1)),
		h(7, "x.f.fr", custom(2)),
		h(8, "y.f.fr", func(p *host.Host) { p.TLS = host.TLSACME }),
	}, []stream.Stream{
		{ID: 1, Protocol: "tcp", ListenPort: 20001, TargetHost: "db", TargetPort: 5432, Enabled: true},
		{ID: 2, Protocol: "udp", ListenPort: 20001, TargetHost: "fd00::1", TargetPort: 53, Enabled: true},
	}, o)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "config.json")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "validate", "--config", file)
	cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// TestExactBeforeWildcard : un nom exact l'emporte sur *., quel que soit l'ordre
// de création, et garde son propre certificat.
func TestExactBeforeWildcard(t *testing.T) {
	hosts := []host.Host{
		h(1, "*.a.fr"),
		h(2, "app.a.fr", func(p *host.Host) { p.TLS = host.TLSACME; p.ForceHTTPS = true }),
	}
	for _, server := range [][]string{https, plain} {
		s := built(t, opts, hosts, server...)
		if exact, wild := strings.Index(s, `"app.a.fr"`), strings.Index(s, `"*.a.fr"`); exact < 0 || wild < exact {
			t.Errorf("ordre des routes : %s", s)
		}
	}
	s := built(t, opts, hosts, "apps", "tls")
	has(t, s, `"certificates":{"automate":["app.a.fr"]}`)
	// La politique du nom exact précède celle du joker.
	if strings.Index(s, `"subjects":["app.a.fr"]`) > strings.Index(s, `"subjects":["*.a.fr"]`) {
		t.Errorf("ordre des politiques : %s", s)
	}
	lacks(t, built(t, opts, []host.Host{h(1, "*.a.fr"), h(2, "b.fr"), h(3, "x.y.a.fr")}, "apps", "tls"), `"automate"`)
}

// TestTargetReceivesRequestedHost : une cible HTTPS reçoit le nom demandé, comme
// une cible HTTP.
func TestTargetReceivesRequestedHost(t *testing.T) {
	s := built(t, opts, []host.Host{h(1, "a.fr", func(p *host.Host) { p.Scheme = "https" })}, https...)
	has(t, s, `"set":{"Host":["{http.request.hostport}"],"X-Real-IP":["{http.request.remote.host}"]}`)
}

// TestSessionCookieNotForwarded : une cible ne reçoit jamais le cookie de
// session de Gatewarden, et garde les autres.
func TestSessionCookieNotForwarded(t *testing.T) {
	hosts := []host.Host{h(1, "a.fr")}
	s := built(t, opts, hosts, https...)
	has(t, s, `"replace":{"Cookie":[{"replace":"","search_regexp":"(^|;)\\s*gw_session=[^;]*"},{"replace":"","search_regexp":"^;\\s*"}]}`)
	o := opts
	o.KeepSessionCookie = true
	lacks(t, built(t, o, hosts, https...), `gw_session`)

	re, first := regexp.MustCompile(sessionCookieRE), regexp.MustCompile(leftoverRE)
	for in, want := range map[string]string{
		"a=1; gw_session=x; b=2":         "a=1; b=2",
		"gw_session=x; b=2; c=3":         "b=2; c=3",
		"a=1; gw_session=x":              "a=1",
		"gw_session=x":                   "",
		"gw_session=x; gw_session=y":     "",
		"a=1; xgw_session=x; gw_other=2": "a=1; xgw_session=x; gw_other=2",
	} {
		if got := first.ReplaceAllString(re.ReplaceAllString(in, ""), ""); got != want {
			t.Errorf("%q → %q, attendu %q", in, got, want)
		}
	}
}

// TestDNSPolicies : une politique par compte DNS utilisé, avec ses réglages.
func TestDNSPolicies(t *testing.T) {
	o := opts
	o.DNSResolvers = []string{"192.0.2.1:53"}
	o.DNSAccounts = map[int64]DNSAccount{
		1: {Provider: "gandi", Settings: map[string]string{"bearer_token": "t1"}},
		2: {Provider: "ovh", Settings: map[string]string{"endpoint": "ovh-eu"}},
		3: {Provider: "gandi", Settings: map[string]string{"bearer_token": "inutilisé"}},
	}
	use := func(account int64) func(*host.Host) {
		return func(p *host.Host) { p.TLS = host.TLSACME; p.DNSAccountID = &account }
	}
	hosts := []host.Host{h(1, "*.a.fr", use(1)), h(2, "b.fr", use(2)), h(3, "c.fr", func(p *host.Host) { p.TLS = host.TLSACME })}
	s := built(t, o, hosts, "apps", "tls")
	has(t, s, `"challenges":{"dns":{"provider":{"bearer_token":"t1","name":"gandi"},"resolvers":["192.0.2.1:53"]}}`,
		`"provider":{"endpoint":"ovh-eu","name":"ovh"}`, `"subjects":["*.a.fr"]`, `"subjects":["b.fr"]`, `"subjects":["c.fr"]`)
	lacks(t, s, "inutilisé")
	has(t, built(t, o, hosts), `"config":{"persist":false}`)
	if _, err := Build([]host.Host{h(1, "a.fr", use(9))}, nil, o); err == nil {
		t.Fatal("compte absent accepté")
	}
}

// redirectTo change un hôte en redirection permanente vers url.
func redirectTo(url string, keepPath bool) func(*host.Host) {
	return func(p *host.Host) {
		p.Kind, p.RedirectURL, p.RedirectCode, p.KeepPath = host.KindRedirect, url, 301, keepPath
	}
}

// TestRedirectRoutes : code et destination, avec ou sans le chemin demandé ; les
// réglages TLS s'appliquent comme pour un proxy.
func TestRedirectRoutes(t *testing.T) {
	keep := []host.Host{h(1, "a.fr", redirectTo("https://b.fr/x/", true), func(p *host.Host) { p.HSTS = true })}
	s := built(t, opts, keep, https...)
	has(t, s, `"status_code":301`, `"Location":["https://b.fr/x{http.request.uri}"]`, `Strict-Transport-Security`, `"h3"`)
	lacks(t, s, `"dial"`)
	has(t, built(t, opts, keep, plain...), `"Location":["https://b.fr/x{http.request.uri}"]`)
	has(t, built(t, opts, keep, "apps", "tls"), `"a.fr"`)

	s = built(t, opts, []host.Host{h(1, "a.fr", redirectTo("https://b.fr/x/", false), func(p *host.Host) { p.ForceHTTPS = true })})
	has(t, s, `"Location":["https://b.fr/x/"]`, `"status_code":308`)
}

// TestNotFoundRoutes : 404 en HTTP comme en HTTPS, avec un certificat.
func TestNotFoundRoutes(t *testing.T) {
	hosts := []host.Host{h(1, "a.fr", func(p *host.Host) { p.Kind = host.KindNotFound })}
	for _, server := range [][]string{https, plain} {
		s := built(t, opts, hosts, server...)
		has(t, s, `"match":[{"host":["a.fr"]}]`, `"status_code":404`, `Page introuvable`)
		lacks(t, s, `"dial"`)
	}
	has(t, built(t, opts, hosts, "apps", "tls"), `"subjects":["a.fr"]`)
}

// TestStreamsConfig : un serveur layer4 par stream actif, rien sans stream.
func TestStreamsConfig(t *testing.T) {
	data, err := Build(nil, []stream.Stream{
		{ID: 1, Protocol: "tcp", ListenPort: 5001, TargetHost: "db", TargetPort: 7001, Enabled: true},
		{ID: 2, Protocol: "udp", ListenPort: 5001, TargetHost: "fd00::1", TargetPort: 7002, Enabled: true},
		{ID: 3, Protocol: "tcp", ListenPort: 5003, TargetHost: "off", TargetPort: 7003},
	}, opts)
	if err != nil {
		t.Fatal(err)
	}
	has(t, string(data), `"layer4":{"servers":{`,
		`"tcp-5001":{"listen":["tcp/:5001"],"routes":[{"handle":[{"handler":"proxy","upstreams":[{"dial":["tcp/db:7001"]}]}]}]}`,
		`"udp-5001":{"listen":["udp/:5001"],"routes":[{"handle":[{"handler":"proxy","upstreams":[{"dial":["udp/[fd00::1]:7002"]}]}]}]}`)
	lacks(t, string(data), "5003", `"off:`)
	data, _ = Build(nil, []stream.Stream{{ID: 3, Protocol: "tcp", ListenPort: 5003, TargetHost: "off", TargetPort: 7003}}, opts)
	lacks(t, string(data), "layer4")
}

// custom fait utiliser à un hôte le certificat importé id.
func custom(id int64) func(*host.Host) {
	return func(p *host.Host) { p.TLS, p.CertificateID = host.TLSCustom, &id }
}

// TestCustomCertificateConfig : seuls les certificats utilisés sont chargés ;
// chaque hôte a le sien, et les autres noms gardent le leur.
func TestCustomCertificateConfig(t *testing.T) {
	o := opts
	o.Certificates = map[int64]Certificate{
		1: {CertPEM: "C1", KeyPEM: "K1", Names: []string{"*.a.fr", "b.fr"}},
		2: {CertPEM: "C2", KeyPEM: "K2", Names: []string{"x.a.fr"}},
		3: {CertPEM: "C3", KeyPEM: "K3", Names: []string{"z.fr"}},
	}
	hosts := []host.Host{
		h(1, "*.a.fr", custom(1)), h(2, "x.a.fr", custom(2)),
		h(3, "y.a.fr", func(p *host.Host) { p.TLS = host.TLSACME }),
		h(4, "b.fr"), h(5, "c.fr"),
		h(6, "z.fr", custom(3), func(p *host.Host) { p.Enabled = false }),
	}
	tls := built(t, o, hosts, "apps", "tls")
	has(t, tls, `"load_pem":[{"certificate":"C1","key":"K1","tags":["cert-1"]},{"certificate":"C2","key":"K2","tags":["cert-2"]}]`,
		`"automate":["y.a.fr","b.fr"]`)
	lacks(t, tls, "C3", `"*.a.fr"`, `"x.a.fr"`)
	// « y.a.fr » précède le joker importé, qui prendrait ses connexions.
	const min = `"protocol_min":"tls1.2"`
	has(t, built(t, o, hosts, https...), `"tls_connection_policies":[`+
		`{"certificate_selection":{"any_tag":["cert-2"]},"match":{"sni":["x.a.fr"]},`+min+`},`+
		`{"match":{"sni":["y.a.fr"]},`+min+`},`+
		`{"certificate_selection":{"any_tag":["cert-1"]},"match":{"sni":["*.a.fr"]},`+min+`},`+
		`{`+min+`}]`)
	if _, err := Build([]host.Host{h(1, "a.fr", custom(9))}, nil, o); err == nil {
		t.Fatal("certificat absent accepté")
	}
}
