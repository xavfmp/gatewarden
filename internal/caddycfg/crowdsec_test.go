package caddycfg

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gatewarden/internal/host"
)

// banned active CrowdSec sur un hôte.
func banned(p *host.Host) { p.CrowdSec = true }

// withCrowdSec renvoie opts avec CrowdSec réglé.
func withCrowdSec() Options {
	o := opts
	o.CrowdSec = &CrowdSec{URL: "http://crowdsec:8080", Key: "la-clé", LogFile: "/logs/access.log"}
	return o
}

// TestCrowdSecHandler : une adresse bannie est refusée avant le WAF et la cible,
// sur les seuls sites qui le demandent.
func TestCrowdSecHandler(t *testing.T) {
	hosts := []host.Host{h(1, "a.fr", protected(host.WAFBlock), banned), h(2, "b.fr")}
	for _, server := range [][]string{https, plain} {
		s := built(t, withCrowdSec(), hosts, server...)
		order := []int{strings.Index(s, `"handler":"crowdsec"`), strings.Index(s, `"handler":"waf"`), strings.Index(s, `"handler":"reverse_proxy"`)}
		if order[0] < 0 || order[1] < order[0] || order[2] < order[1] || strings.Count(s, `"handler":"crowdsec"`) != 1 {
			t.Errorf("%s : %v", server[3], order)
		}
		has(t, s, `"logger_names":{"a.fr":["gatewarden"]}`, `"skip_unmapped_hosts":true`)
	}
	has(t, built(t, withCrowdSec(), hosts, "apps", "crowdsec"), `"api_key":"la-clé"`)
	has(t, built(t, withCrowdSec(), hosts, "logging"), `"/logs/access.log"`, `"exclude":["http.log.access.gatewarden"]`)
}

// TestCrowdSecNotConfigured : un hôte qui demande CrowdSec est servi quand même
// s'il n'est plus réglé ; et sans hôte concerné, rien n'est journalisé.
func TestCrowdSecNotConfigured(t *testing.T) {
	data, err := Build([]host.Host{h(1, "a.fr", banned)}, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	has(t, string(data), "reverse_proxy")
	lacks(t, string(data), "crowdsec", "logging", "logger_names")
	redirect := h(2, "b.fr", redirectTo("https://a.fr", false), banned)
	data, _ = Build([]host.Host{h(1, "a.fr"), redirect}, nil, withCrowdSec())
	lacks(t, string(data), `"handler":"crowdsec"`, "logging", "logger_names")
}

// TestCrowdSecDown : CrowdSec injoignable, les sites répondent, et le journal ne
// contient que ceux qui sont concernés.
func TestCrowdSecDown(t *testing.T) {
	log := filepath.Join(t.TempDir(), "sous-dossier", "access.log")
	o := Options{CrowdSec: &CrowdSec{URL: "http://127.0.0.1:1", Key: "la-clé-de-crowdsec", LogFile: log}}
	var caddy strings.Builder
	s := serveWith(t, o, &caddy, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }),
		h(1, "a.fr", banned), h(2, "b.fr"), h(3, "*.c.fr", banned))
	for _, domain := range []string{"a.fr", "b.fr", "x.c.fr"} {
		if code, body := s.ask(domain, "GET", "/?q=1", "", ""); code != 200 || body != "ok" {
			t.Errorf("%s : %d %q", domain, code, body)
		}
	}
	s.stop() // les journaux sont complets
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if text := string(data); strings.Count(text, "\n") != 2 || !strings.Contains(text, `"host":"a.fr"`) || !strings.Contains(text, `"host":"x.c.fr"`) {
		t.Error(text)
	}
	if strings.Contains(caddy.String(), "http.log.access") {
		t.Error("accès recopiés dans le journal général")
	}
}
