package api

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/logs"
	"gatewarden/internal/store"
	"gatewarden/internal/waf"
)

// withLogs renvoie un client connecté et le journal des requêtes, où trois requêtes
// sont déjà écrites.
func withLogs(t *testing.T) (*client, *logs.Service, *Service) {
	t.Helper()
	s, _ := newService(t)
	db, err := logs.Open(filepath.Join(t.TempDir(), "logs.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	l := logs.New(db, logs.Options{Settings: store.LogSettings{Days: 30, SizeMiB: 500}})
	t.Cleanup(func() { l.Close() })
	for i, uri := range []string{"/a?token=secret", "/b", "/c"} {
		fmt.Fprintf(l, `{"logger":"http.log.access.requests","ts":%d,"request":{"client_ip":"203.0.113.%d","method":"GET","host":"a.fr","uri":%q},"status":%d,"gw_site":"a.fr","gw_log":"full"}`+"\n",
			now.Unix(), i, uri, 200+i*102)
	}
	c := &client{remote: "192.168.1.2:4000", h: NewRouter(s, RouterConfig{SetupToken: "jeton", RequestLog: l,
		WAFEvents: fakeEvents{{Ref: "r", IP: "203.0.113.9", Rules: []waf.Rule{}}}})}
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	c.expect(t, "POST", "/api/login", loginBody, 200, "")
	c.expect(t, "GET", "/api/me", "", 200, "")
	for range 300 {
		if len(c.expect(t, "GET", "/api/requests", "", 200, "")["requests"].([]any)) == 3 {
			return c, l, s
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("requêtes non écrites")
	return nil, nil, nil
}

// TestRequestsAPI : recherche, détail, erreurs de saisie.
func TestRequestsAPI(t *testing.T) {
	c, _, _ := withLogs(t)
	now := time.Now().UnixMilli()
	for query, want := range map[string]int{
		"": 3, "site=a.fr": 3, "site=": 0, "ip=203.0.113.1": 1, "ip=203.0.113.0/31": 2, "ip=::ffff:203.0.113.1": 1, "status=404": 1, "country=none": 0, "country=DE": 3, "country=de": 3, "country=FR": 0, "status=4XX": 1,
		"text=/B": 1, "text=secret": 0, "text=token": 1, "text=token%3Dautre": 1, "method=get": 3, "refused=any": 0, "slower=0": 3, "slower=1000": 0, "before=2": 1, "after=2": 1, "after=0": 3,
		fmt.Sprintf("from=%d&to=%d", now-60000, now+60000): 3, fmt.Sprintf("from=%d", now+60000): 0,
	} {
		out := c.expect(t, "GET", "/api/requests?"+query, "", 200, "")
		if got := len(out["requests"].([]any)); got != want {
			t.Errorf("%s : %d, attendu %d", query, got, want)
		}
	}
	for query, code := range map[string]string{"ip=x": "invalid_ip", "status=700": "invalid_status", "status=6xx": "invalid_status", "refused=x": "bad_request",
		"from=5&to=5": "invalid_period", "from=x": "bad_request", "slower=x": "bad_request", "country=x": "bad_request", "country=FRA": "bad_request", "country=%27%27": "bad_request", "before=-1": "bad_request", "text=" + strings.Repeat("a", 201): "invalid_text"} {
		c.expect(t, "GET", "/api/requests?"+query, "", 422, code)
	}
	if out := c.expect(t, "GET", "/api/requests/1", "", 200, ""); out["path"] != "/a" || out["country"] != "DE" || out["query"] != "token=…" || len(out["rules"].([]any)) != 0 {
		t.Error(out)
	}
	c.expect(t, "GET", "/api/requests/99", "", 404, "request_gone")
	c.expect(t, "GET", "/api/requests/x", "", 404, "not_found")
	if codes := c.list(t, "/api/countries"); !strings.Contains(codes, `"NL"`) || strings.Contains(codes, `""`) {
		t.Error(codes)
	}
}

// TestStatsAPI : périodes et fuseaux.
func TestStatsAPI(t *testing.T) {
	c, _, _ := withLogs(t)
	out := c.expect(t, "GET", "/api/stats?period=7d&tz=Europe/Paris", "", 200, "")
	if len(out["bars"].([]any)) != 7 || out["total"].(map[string]any)["requests"] != float64(3) {
		t.Error(out)
	}
	if out = c.expect(t, "GET", "/api/stats/top?period=24h&site=a.fr", "", 200, ""); len(out["ips"].([]any)) != 3 || len(out["notFound"].([]any)) != 1 || len(out["countries"].([]any)) != 1 {
		t.Error(out)
	}
	c.expect(t, "GET", "/api/stats?period=1y", "", 422, "invalid_period")
	for _, tz := range []string{"Local", "../../etc/passwd", "Mars/Olympus"} {
		c.expect(t, "GET", "/api/stats?period=24h&tz="+tz, "", 422, "bad_request")
	}
}

// TestLogSettingsAPI : réglages appliqués aussitôt, ailleurs aussi ; l'existant n'est
// pas réécrit, et la réponse le dit.
func TestLogSettingsAPI(t *testing.T) {
	c, l, s := withLogs(t)
	out := c.expect(t, "GET", "/api/logs/settings", "", 200, "")
	if out["days"] != float64(30) || out["sizeMib"] != float64(500) || out["maskIp"] != false || out["unavailable"] != "" || out["status"].(map[string]any)["oldest"] == float64(0) {
		t.Fatal(out)
	}
	if ip := c.list(t, "/api/security/events"); !strings.Contains(ip, "203.0.113.9") || !strings.Contains(ip, `"country":"DE"`) {
		t.Error(ip)
	}
	out = c.expect(t, "PUT", "/api/logs/settings", `{"days":0,"sizeMib":10,"version":1}`, 422, "validation")
	if len(out["fields"].([]any)) != 2 {
		t.Error(out)
	}
	if out = c.expect(t, "PUT", "/api/logs/settings", `{"days":7,"sizeMib":100,"maskIp":true,"version":1}`, 200, ""); out["keepsAddresses"] != true || out["version"] != float64(2) {
		t.Error(out)
	}
	if out = c.expect(t, "PUT", "/api/logs/settings", `{"days":8,"sizeMib":100,"maskIp":true,"version":2}`, 200, ""); out["keepsAddresses"] != false {
		t.Error(out)
	}
	c.expect(t, "PUT", "/api/logs/settings", `{"days":7,"sizeMib":100,"version":1}`, 409, "stale")
	if !l.MaskIP() || strings.Contains(c.list(t, "/api/security/events"), "203.0.113.9") {
		t.Error("masque non appliqué")
	}
	if entries, err := s.store.ListAudit(t.Context(), 1); err != nil || entries[0].Action != "logs.settings" {
		t.Error(entries, err)
	}
}

// TestClearLogs : avec le bon mot de passe seulement, et inscrit au journal.
func TestClearLogs(t *testing.T) {
	c, _, s := withLogs(t)
	c.expect(t, "DELETE", "/api/logs", `{"password":"faux"}`, 401, "invalid_credentials")
	if len(c.expect(t, "GET", "/api/requests", "", 200, "")["requests"].([]any)) != 3 {
		t.Fatal("effacé")
	}
	c.expect(t, "DELETE", "/api/logs", `{"password":"un mot de passe long"}`, 204, "")
	if len(c.expect(t, "GET", "/api/requests", "", 200, "")["requests"].([]any)) != 0 {
		t.Fatal("pas effacé")
	}
	if entries, err := s.store.ListAudit(t.Context(), 1); err != nil || entries[0].Action != "logs.clear" {
		t.Error(entries, err)
	}
}

// TestLogsGuards : rien sans session ; sans base, la raison est dite et les réglages
// restent lisibles.
func TestLogsGuards(t *testing.T) {
	s, _ := newService(t)
	c := &client{remote: "192.168.1.2:4000", h: NewRouter(s, RouterConfig{SetupToken: "jeton", RequestLogError: "logs_too_new"})}
	routes := [][2]string{{"GET", "/api/requests"}, {"GET", "/api/requests/1"}, {"GET", "/api/stats"}, {"GET", "/api/stats/top"}, {"PUT", "/api/logs/settings"}, {"DELETE", "/api/logs"}}
	for _, r := range append(routes, [2]string{"GET", "/api/logs/settings"}) {
		c.expect(t, r[0], r[1], "{}", 401, "unauthorized")
	}
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	c.expect(t, "POST", "/api/login", loginBody, 200, "")
	c.expect(t, "GET", "/api/me", "", 200, "")
	for _, r := range routes {
		c.expect(t, r[0], r[1], "{}", 503, "logs_too_new")
	}
	if out := c.expect(t, "GET", "/api/logs/settings", "", 200, ""); out["unavailable"] != "logs_too_new" {
		t.Error(out)
	}
}
