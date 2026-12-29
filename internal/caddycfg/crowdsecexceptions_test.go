package caddycfg

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/host"
)

// fakeLAPI imite CrowdSec, qui bannit les adresses values.
func fakeLAPI(t *testing.T, values ...string) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/decisions/stream" {
			io.WriteString(w, "null")
			return
		}
		var list []string
		for i, v := range values {
			list = append(list, fmt.Sprintf(`{"id":%d,"duration":"1h","origin":"lists","scenario":"essai","scope":"Ip","type":"ban","value":%q}`, i+1, v))
		}
		fmt.Fprintf(w, `{"new":[%s],"deleted":null}`, strings.Join(list, ","))
	}))
	t.Cleanup(s.Close)
	return s.URL
}

// okTarget est une cible qui répond toujours.
var okTarget = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })

// logged renvoie combien de lignes de text, un journal de Caddy, demandent uri à domain.
func logged(text, domain, uri string) (n int) {
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "handled request") && strings.Contains(line, fmt.Sprintf(`"host":%q`, domain)) && strings.Contains(line, fmt.Sprintf(`"uri":%q`, uri)) {
			n++
		}
	}
	return n
}

// TestCrowdSecPaths : une requête sous un chemin ignoré ne parvient pas au journal que lit
// CrowdSec, réussie ou non, mais reste dans celui des requêtes. Une adresse ambiguë, un autre
// chemin ou un autre site comptent toujours.
func TestCrowdSecPaths(t *testing.T) {
	file := filepath.Join(t.TempDir(), "access.log")
	o := Options{RequestLog: true, CrowdSec: &CrowdSec{URL: "http://127.0.0.1:1", Key: "la-clé-de-crowdsec", LogFile: file}}
	quiet := func(p *host.Host) { p.CrowdSecPaths = []string{"/seafhttp/"} }
	off := func(p *host.Host) { p.Log = host.LogOff }
	var requests strings.Builder
	s := serveWith(t, o, &requests, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/absent") {
			w.WriteHeader(404)
		}
	}), h(1, "a.fr", banned, quiet), h(2, "b.fr", banned), h(3, "muet.fr", banned, quiet, off))
	type ask struct {
		domain, uri         string
		watched, registered int
	}
	asks := []ask{
		{"a.fr", "/seafhttp/block/1", 0, 1}, {"a.fr", "/seafhttp?x=1", 0, 1}, {"a.fr", "/seafhttp/absent", 0, 1},
		{"a.fr", "/", 1, 1}, {"a.fr", "/seafhttpx", 1, 1}, {"a.fr", "/seafhttp/%2e%2e/login", 1, 1},
		{"b.fr", "/seafhttp/block/1", 1, 1},
		{"muet.fr", "/seafhttp/block/1", 0, 0}, {"muet.fr", "/", 1, 0},
	}
	for _, a := range asks {
		s.ask(a.domain, "GET", a.uri, "", "")
	}
	s.stop() // les journaux sont complets
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range asks {
		if n := logged(string(data), a.domain, a.uri); n != a.watched {
			t.Errorf("%s%s : %d ligne(s) pour CrowdSec au lieu de %d", a.domain, a.uri, n, a.watched)
		}
		if n := logged(requests.String(), a.domain, a.uri); n != a.registered {
			t.Errorf("%s%s : %d requête(s) enregistrée(s) au lieu de %d", a.domain, a.uri, n, a.registered)
		}
	}
}

// TestCrowdSecPathsRedirect : la redirection vers HTTPS d'un chemin ignoré ne compte pas non plus.
func TestCrowdSecPathsRedirect(t *testing.T) {
	x := h(1, "a.fr", banned, func(p *host.Host) { p.ForceHTTPS, p.CrowdSecPaths = true, []string{"/seafhttp/"} })
	has(t, built(t, withCrowdSec(), []host.Host{x}, plain...), "seafhttp", "log_skip")
	x.CrowdSec = false // sans CrowdSec, rien à taire
	lacks(t, built(t, withCrowdSec(), []host.Host{x}, plain...), "seafhttp")
}

// TestCrowdSecAllowed : une adresse autorisée passe malgré son bannissement, et ses requêtes
// ne parviennent pas à CrowdSec. Sans elle, la même adresse est refusée partout, y compris
// sous un chemin ignoré.
func TestCrowdSecAllowed(t *testing.T) {
	for _, tc := range []struct {
		allowed []string
		code    int
	}{{nil, 403}, {[]string{"192.0.2.0/24"}, 403}, {[]string{"192.0.2.0/24", "127.0.0.1"}, 200}, {[]string{"127.0.0.0/8"}, 200}} {
		t.Run(strings.Join(tc.allowed, " "), func(t *testing.T) {
			t.Parallel()
			file := filepath.Join(t.TempDir(), "access.log")
			o := Options{RequestLog: true, Allowed: tc.allowed, CrowdSec: &CrowdSec{URL: fakeLAPI(t, "127.0.0.1"), Key: "la-clé-de-crowdsec", LogFile: file}}
			var requests strings.Builder
			s := serveWith(t, o, &requests, okTarget, h(1, "a.fr", banned, func(p *host.Host) { p.CrowdSecPaths = []string{"/seafhttp/"} }), h(2, "b.fr"))
			// La liste arrive peu après le démarrage.
			got := 0
			for range 50 {
				if got, _ = s.ask("a.fr", "GET", "/", "", ""); got == tc.code && tc.code == 403 {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			sub, _ := s.ask("a.fr", "GET", "/seafhttp/x", "", "")
			other, _ := s.ask("b.fr", "GET", "/", "", "")
			if got != tc.code || sub != tc.code || other != 200 {
				t.Errorf("site %d, chemin ignoré %d, attendu %d ; site sans CrowdSec %d", got, sub, tc.code, other)
			}
			s.stop()
			data, _ := os.ReadFile(file)
			if seen := logged(string(data), "a.fr", "/") > 0; seen != (tc.code == 403) {
				t.Errorf("vue par CrowdSec : %v", seen)
			}
			if logged(requests.String(), "a.fr", "/") == 0 {
				t.Error("requête absente du journal des requêtes")
			}
		})
	}
}
