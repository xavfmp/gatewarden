package api

import (
	"fmt"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/store"
)

// scrape lit path avec l'en-tête Authorization donné.
func (c *client) scrape(path, authorization string) (int, string) {
	req := httptest.NewRequest("GET", path, nil)
	req.RemoteAddr = c.remote
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// TestMonitoringAccess : fermé au départ ; seul le dernier jeton ouvre les deux pages, et
// il n'ouvre rien d'autre.
func TestMonitoringAccess(t *testing.T) {
	c, _, s, now := signedIn(t)
	pages := []string{"/metrics", "/api/v1/status"}
	for _, page := range pages {
		if status, _ := c.scrape(page, "Bearer x"); status != 404 {
			t.Fatal(page, status)
		}
		c.expect(t, "GET", page, "", 404, "not_found") // même connecté à l'interface
	}
	if out := c.expect(t, "GET", "/api/monitoring", "", 200, ""); out["enabled"] != false || out["created"] != float64(0) {
		t.Fatal(out)
	}
	first := c.expect(t, "POST", "/api/monitoring", "", 200, "")["token"].(string)
	*now = now.Add(time.Minute)
	token := c.expect(t, "POST", "/api/monitoring", "", 200, "")["token"].(string)
	if len(token) < 40 || token == first {
		t.Fatal("jeton faible ou répété")
	}
	m, err := s.store.Monitoring(t.Context())
	if err != nil || m.TokenHash == "" || strings.Contains(m.TokenHash, token) || !m.Created.Equal(*now) {
		t.Fatal(m, err)
	}
	out := c.expect(t, "GET", "/api/monitoring", "", 200, "")
	if _, shown := out["token"]; shown || out["enabled"] != true || out["lastRead"] != float64(0) {
		t.Fatal(out)
	}
	for _, page := range pages {
		c.expect(t, "GET", page, "", 401, "unauthorized") // une session ne suffit pas
		for _, wrong := range []string{"", "Bearer", "Bearer ", "Bearer " + first, "Basic " + token, token, "Bearer " + m.TokenHash} {
			if status, body := c.scrape(page, wrong); status != 401 || strings.Contains(body, "gatewarden_") {
				t.Fatal(page, wrong, status)
			}
		}
		if status, _ := c.scrape(page+"?token="+token, ""); status != 401 {
			t.Fatal("jeton accepté dans l'adresse", status)
		}
		if status, body := c.scrape(page, "bearer "+token); status != 200 {
			t.Fatal(page, status, body)
		}
	}
	if out := c.expect(t, "GET", "/api/monitoring", "", 200, ""); out["lastRead"] != float64(now.Unix()) {
		t.Fatal(out)
	}
	for _, path := range []string{"/api/hosts", "/api/monitoring", "/api/requests", "/api/audit", "/api/backup/auto", "/api/me"} {
		if status, _ := c.scrape(path, "Bearer "+token); status != 401 {
			t.Fatal("le jeton ouvre", path, status)
		}
	}
	audit := c.list(t, "/api/audit")
	if strings.Count(audit, "monitoring.token") != 2 || strings.Contains(audit, token) {
		t.Fatal(audit)
	}
	c.expect(t, "DELETE", "/api/monitoring", "", 200, "")
	if status, _ := c.scrape("/metrics", "Bearer "+token); status != 404 {
		t.Fatal("jeton retiré encore valable", status)
	}
	if status, _ := c.scrape("/metrics", "Bearer "); status != 404 {
		t.Fatal("ouvert sans jeton", status)
	}
	c.csrf = "faux"
	c.expect(t, "POST", "/api/monitoring", "", 403, "csrf")
	c.cookie = nil
	c.expect(t, "GET", "/api/monitoring", "", 401, "unauthorized")
}

// TestMonitorStatus : les alertes en cours, et elles seules, font un problème.
func TestMonitorStatus(t *testing.T) {
	c, _, s, now := signedIn(t)
	bearer := "Bearer " + c.expect(t, "POST", "/api/monitoring", "", 200, "")["token"].(string)
	if status, body := c.scrape("/api/v1/status", bearer); status != 200 || !strings.Contains(body, `"problems":[],"status":"ok"`) {
		t.Fatal(status, body)
	}
	open := &store.Alert{Problem: store.Problem{Kind: "target", Subject: "a.fr", Detail: "refused"}, Since: *now}
	closed := &store.Alert{Problem: store.Problem{Kind: "disk"}, Since: *now, Ended: now.Add(time.Minute)}
	if err := s.store.SaveAlerts(t.Context(), []*store.Alert{open, closed}, *now); err != nil {
		t.Fatal(err)
	}
	if status, body := c.scrape("/api/v1/status", bearer); status != 200 || !strings.Contains(body, `"status":"problem"`) ||
		!strings.Contains(body, `"problems":[{"kind":"target","subject":"a.fr","count":0,"detail":"refused","since":1800000000}]`) {
		t.Fatal(status, body)
	}
	if _, body := c.scrape("/metrics", bearer); !strings.Contains(body, `gatewarden_problems{kind="target"} 1`) || !strings.Contains(body, `gatewarden_problems{kind="disk"} 0`) {
		t.Fatal(body)
	}
}

// TestMetrics : le format de Prometheus, les nombres attendus, et rien sur les visiteurs.
func TestMetrics(t *testing.T) {
	c, l, _ := withLogs(t) // trois requêtes, sans durée
	fmt.Fprintf(l, `{"logger":"http.log.access.requests","ts":%d,"request":{"client_ip":"193.0.6.7","method":"GET","host":"a.fr","uri":"/lent"},"status":200,"duration":0.3,"gw_site":"a.fr","gw_log":"full"}`+"\n", time.Now().Unix())
	for _, domain := range []string{"a.fr", "muet.fr"} {
		c.expect(t, "POST", "/api/hosts", `{"domains":["`+domain+`"],"scheme":"http","targetHost":"app","targetPort":80,"tls":"internal","enabled":true}`, 201, "")
	}
	c.expect(t, "POST", "/api/hosts", `{"domains":["discret.fr"],"scheme":"http","targetHost":"app","targetPort":80,"tls":"internal","enabled":true,"log":"off"}`, 201, "")
	bearer := "Bearer " + c.expect(t, "POST", "/api/monitoring", "", 200, "")["token"].(string)
	status, body := c.scrape("/metrics", bearer)
	if status != 200 {
		t.Fatal(status, body)
	}
	for _, line := range []string{
		`gatewarden_requests_total{site="a.fr",code="2xx"} 2`, `gatewarden_requests_total{site="a.fr",code="3xx"} 1`, `gatewarden_requests_total{site="a.fr",code="4xx"} 1`,
		`gatewarden_requests_total{site="muet.fr",code="2xx"} 0`, `gatewarden_requests_total{site="_unknown",code="4xx"} 0`,
		`gatewarden_refused_requests_total{site="a.fr",by="waf"} 0`,
		`gatewarden_request_duration_seconds_bucket{site="a.fr",le="0.2"} 0`, `gatewarden_request_duration_seconds_bucket{site="a.fr",le="1"} 1`, `gatewarden_request_duration_seconds_bucket{site="a.fr",le="+Inf"} 1`, `gatewarden_request_duration_seconds_count{site="a.fr"} 1`, `gatewarden_request_duration_seconds_sum{site="a.fr"} 0.3`,
	} {
		if !strings.Contains(body, line+"\n") {
			t.Errorf("absent : %s", line)
		}
	}
	for _, leak := range []string{"193.0.6.", "secret", "/a", "discret.fr", "admin@"} {
		if strings.Contains(strings.ReplaceAll(body, "text/a", ""), leak) {
			t.Errorf("présent : %s", leak)
		}
	}
	// Chaque ligne se lit, chaque mesure est annoncée une fois, aucune série n'est répétée.
	comment := regexp.MustCompile(`^# (HELP|TYPE) (gatewarden_[a-z_]+) .+$`)
	sample := regexp.MustCompile(`^(gatewarden_[a-z_]+(?:\{(?:[a-z]+="(?:[^"\\\n]|\\["\\n])*",?)+\})?) -?[0-9.]+$`)
	seen := map[string]bool{}
	for line := range strings.Lines(body) {
		line = strings.TrimSuffix(line, "\n")
		var k string
		if m := comment.FindStringSubmatch(line); m != nil {
			k = m[1] + m[2]
		} else if m := sample.FindStringSubmatch(line); m != nil {
			k = m[1]
		} else {
			t.Errorf("illisible : %q", line)
		}
		if seen[k] {
			t.Errorf("répété : %q", line)
		}
		seen[k] = true
	}
}

// TestExpositionEscape : un nom saisi par l'administrateur ne peut pas ajouter de ligne.
func TestExpositionEscape(t *testing.T) {
	e := &exposition{}
	e.sample("m", 0.5, "connector", "a\"\\\nb 1", "x", "y")
	if got := e.String(); got != `m{connector="a\"\\\nb 1",x="y"} 0.5`+"\n" {
		t.Fatalf("%q", got)
	}
}
