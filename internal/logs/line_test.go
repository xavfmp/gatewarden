package logs

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"gatewarden/internal/host"
)

// caddyLine renvoie une ligne telle que Caddy l'écrit, modifiée par change.
func caddyLine(change func(line, request map[string]any)) []byte {
	request := map[string]any{"client_ip": "203.0.113.7", "remote_ip": "203.0.113.7", "proto": "HTTP/2.0", "method": "GET", "host": "a.fr", "uri": "/"}
	line := map[string]any{"level": "info", "ts": 1798113980.1279, "logger": "http.log.access.requests", "msg": "handled request",
		"request": request, "bytes_read": 3, "duration": 0.0126, "size": 42, "status": 200, "gw_site": "a.fr", "gw_log": "full"}
	if change != nil {
		change(line, request)
	}
	data, _ := json.Marshal(line)
	return data
}

// TestLine : chaque champ est lu.
func TestLine(t *testing.T) {
	r, level, ok := parse(caddyLine(func(l, q map[string]any) {
		q["uri"] = "/a/b?q=secret"
		l["gw_agent"], l["gw_referer"], l["gw_member"], l["gw_waf"] = "Mozilla/5.0", "https://b.fr/x?y=secret#z", "alice", "abc"
	}))
	want := Request{At: 1798113980127, Site: "a.fr", Host: "a.fr", IP: "203.0.113.7", Method: "GET", Path: "/a/b", Query: "q=…", Status: 200,
		Duration: 12, Received: 3, Sent: 42, Proto: "HTTP/2.0", Agent: "Mozilla/5.0", Referer: "https://b.fr/x", Member: "alice", Ref: "abc"}
	if !ok || level != host.LogFull || r != want {
		t.Fatalf("%v %v\n%+v\n%+v", ok, level, r, want)
	}
	for _, other := range []string{"", "{", `"x"`, "null", "Caddy http.log.access.requests", `{"logger":"tls","msg":"http.log.access.requests"}`} {
		if _, _, ok := parse([]byte(other)); ok {
			t.Errorf("acceptée : %s", other)
		}
	}
	// Une réponse interrompue : Caddy écrit une durée nulle, faute de la connaître.
	if r, _, ok := parse(caddyLine(func(l, _ map[string]any) { l["duration"] = 0 })); !ok || r.Duration != -1 {
		t.Error(ok, r.Duration)
	}
	// Un nom inconnu n'a ni site ni niveau : il est gardé en entier.
	if r, level, ok := parse(caddyLine(func(l, q map[string]any) { delete(l, "gw_site"); delete(l, "gw_log"); q["host"] = "X.fr:80" })); !ok || level != host.LogFull || r.Site != "" || r.Host != "x.fr" {
		t.Error(ok, level, r)
	}
	// La validation d'un certificat, à laquelle Caddy répond seul, n'est pas une visite.
	if _, _, ok := parse(caddyLine(func(l, q map[string]any) { delete(l, "gw_site"); q["uri"] = "/.well-known/acme-challenge/x" })); ok {
		t.Error("validation comptée")
	}
}

// TestLineRefused : la première protection non franchie est celle qui a refusé.
func TestLineRefused(t *testing.T) {
	for _, c := range []struct {
		guards, passed string
		status         int
		want           string
	}{
		{"", "", 403, ""}, {"crowdsec,access,waf", "", 403, "crowdsec"}, {"crowdsec,access,waf", "crowdsec", 302, "access"},
		{"crowdsec,access,waf", "crowdsec,access", 403, "waf"}, {"crowdsec,access,waf", "crowdsec,access,waf", 403, ""},
		{"access", "", 502, "access"}, {"access", "", 0, ""}, {"waf", "", 200, ""}, {"waf", "", 507, ""},
	} {
		r, _, ok := parse(caddyLine(func(l, _ map[string]any) {
			l["status"] = c.status
			if c.guards != "" {
				l["gw_guards"] = c.guards
			}
			for p := range strings.SplitSeq(c.passed, ",") {
				l["gw_passed_"+p] = "1"
			}
		}))
		if !ok || r.Refused != c.want {
			t.Errorf("%+v : %q", c, r.Refused)
		}
	}
}

// TestCleanURI : aucune valeur de paramètre ne reste, quelle que soit l'écriture.
func TestCleanURI(t *testing.T) {
	for uri, want := range map[string]string{
		"/":                                    "/",
		"/a%20b/c":                             "/a%20b/c",
		"/r?q=SECRET&page=SECRET":              "/r?q=…&page=…",
		"/r?a=1;token=SECRET":                  "/r?a=…&token=…",
		"/r;jsessionid=SECRET/x":               "/r?jsessionid=…",
		"/r%3Ftoken=SECRET":                    "/r?token=…",
		"/r%253ftoken%253dSECRET":              "/r?token=…",
		"/r?a=1?token=SECRET":                  "/r?a=…&token=…",
		"/r?a=1%26token=SECRET":                "/r?a=…",
		"/r?token=abcdEF%2FSECRET%3D%3D":       "/r?token=…",
		"/r?token=abcdEF/SECRET==":             "/r?token=…",
		"/r?token=abcdEF%26SECRET%3Dx":         "/r?token=…",
		"/r?SECRET%3D%3D":                      "/r?…",
		"/r?SECRET%253D%253D":                  "/r?…",
		"/r?q=un/SECRET=x":                     "/r?q=…",
		"/x&token=abc/SECRET":                  "/x&token=…",
		"/x&token=abc%2FSECRET%3D%3D":          "/x&token=…",
		"/r?a=x=SECRET":                        "/r?a=…",
		"/r?SECRET":                            "/r?…",
		"/r?SECRET=":                           "/r?…",
		"/r?U0VDUkVU==":                        "/r?…",
		"/r?" + strings.Repeat("a", 60) + "=1": "/r?…",
		"/r?a[]=SECRET&b.c-d=SECRET":           "/r?a[]=…&b.c-d=…",
		"/r?":                                  "/r",
		"/r?&&":                                "/r",
		"/r#token=SECRET":                      "/r?token=…",
		"/x&token=SECRET":                      "/x&token=…",
		"/reset/token=SECRET/fin":              "/reset/token=…",
		"/reset/token%3DSECRET/fin":            "/reset/token=…",
		"http://bob:SECRET@a.fr/x?y=SECRET":    "/x?y=…",
		"http://bob:SECRET@a.fr":               "/",
		"bob:SECRET@a.fr:443":                  "a.fr:443",
		"*":                                    "*",
		"/.gatewarden/auth?code=SECRET":        "/.gatewarden/auth?code=…",
		"/<b>\u202e\n\x00é":                    "/<b>���é",
	} {
		path, query := cleanURI(uri)
		if query != "" {
			path += "?" + query
		}
		if path != want {
			t.Errorf("%q : %q, attendu %q", uri, path, want)
		}
	}
}

// TestLineBounds : des textes démesurés ou invalides donnent une ligne bornée et
// lisible.
func TestLineBounds(t *testing.T) {
	long := strings.Repeat("é", 1<<20)
	r, _, ok := parse(caddyLine(func(l, q map[string]any) {
		q["uri"] = "/" + long + "?" + strings.Repeat("a=1&", 1<<18)
		q["host"], q["method"], q["proto"], q["client_ip"] = long, long, long, long
		l["gw_agent"], l["gw_referer"], l["gw_member"], l["gw_waf"] = long, "https://a.fr/"+long, long, long
	}))
	if !ok {
		t.Fatal("refusée")
	}
	data, _ := json.Marshal(r)
	if len(data) > 7000 || len(r.Path) > maxPath+3 || len(r.Agent) > maxAgent+3 || r.IP != "" {
		t.Fatalf("%d octets : %.200s", len(data), data)
	}
	bad := []byte(strings.Replace(string(caddyLine(func(l, _ map[string]any) { l["gw_agent"] = "XX" })), "XX", "a\xff\xfeb", 1))
	if r, _, ok = parse(bad); !ok || !utf8.ValidString(r.Agent) || r.Agent[0] != 'a' {
		t.Fatal(ok, r.Agent)
	}
}

// TestMaskIP : la fin de l'adresse est effacée.
func TestMaskIP(t *testing.T) {
	for ip, want := range map[string]string{"203.0.113.7": "203.0.113.0", "2001:db8:1:2:3::4": "2001:db8:1::", "::ffff:203.0.113.7": "203.0.113.0", "": "", "x": ""} {
		if got := MaskIP(ip); got != want {
			t.Errorf("%s : %s", ip, got)
		}
	}
}

// FuzzLine : jamais de panique, jamais une valeur de paramètre dans le résultat.
func FuzzLine(f *testing.F) {
	for _, s := range []string{"/", "/a?", "/a;b/", "%3F%", "http://x@y", "/a%25"} {
		f.Add(s, "a")
	}
	f.Fuzz(func(t *testing.T, before, name string) {
		parse([]byte(before))
		const secret = "Zq9SECRETq9Z"
		for _, sep := range []string{"?", ";", "&", "%3f", "%3B", "%253F", "?x=1&", "#"} {
			for _, eq := range []string{"=", "%3D", "%253d"} {
				for _, value := range []string{secret, "ab/" + secret + "==", "ab%2F" + secret + "%3D%3D"} {
					uri := "/" + before + sep + name + eq + value
					path, query := cleanURI(uri)
					if strings.Contains(path+"?"+query, secret) {
						t.Fatalf("%q : %q %q", uri, path, query)
					}
				}
			}
		}
	})
}

// TestLineSpeed : une adresse de 1 Mio, même tordue, ne retient pas la lecture.
func TestLineSpeed(t *testing.T) {
	for _, part := range []string{"a", "%25", "%2525", "%", "/a=", "&a=1", "?", ";", "/%25", "=", "é", "%253"} {
		line := caddyLine(func(_, q map[string]any) { q["uri"] = "/" + strings.Repeat(part, 1<<20/len(part)) })
		// Le meilleur de cinq essais : une machine chargée en ralentit un, pas tous.
		best := time.Hour
		for range 5 {
			start := time.Now()
			if _, _, ok := parse(line); !ok {
				t.Errorf("%q refusée", part)
			}
			best = min(best, time.Since(start))
		}
		if best > 50*time.Millisecond {
			t.Errorf("%q : %v", part, best)
		}
	}
}

// TestLineValues : les valeurs ne sont gardées que pour un site réglé ainsi, jamais
// celles du portail, et restent bornées et lisibles.
func TestLineValues(t *testing.T) {
	for uri, want := range map[string]string{
		"/api/matomo.php?mode=abc&x=a/b%20c": "/api/matomo.php?mode=abc&x=a/b%20c",
		"/a;b=1/c=2":                         "/a;b=1/c=2",
		"/a?":                                "/a",
		"/a?x=\u202e\n":                      "/a?x=\ufffd\ufffd",
		"/a?x=" + strings.Repeat("y", 5000):  "/a?x=" + strings.Repeat("y", maxValues-2) + "…",
		"/.gatewarden/auth?code=SECRET":      "/.gatewarden/auth?code=…",
		"/%2Egatewarden/auth?code=SECRET":    "/%2Egatewarden/auth?code=…",
		"//.Gatewarden/auth?code=SECRET":     "//.Gatewarden/auth?code=…",
		"http://bob:SECRET@a.fr/x?y=SECRET":  "/x?y=…",
	} {
		r, level, ok := parse(caddyLine(func(l, q map[string]any) { l["gw_log"], q["uri"] = "values", uri }))
		got := r.Path
		if r.Query != "" {
			got += "?" + r.Query
		}
		if !ok || !keepsDetail(level) || got != want {
			t.Errorf("%.60q : %.100q, attendu %.100q", uri, got, want)
		}
	}
	r, _, _ := parse(caddyLine(func(l, _ map[string]any) { l["gw_log"], l["gw_referer"] = "values", "https://b.fr/x?y=SECRET" }))
	if r.Referer != "https://b.fr/x" {
		t.Error(r.Referer)
	}
}
