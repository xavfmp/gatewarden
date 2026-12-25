package caddycfg

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/host"
	"gatewarden/internal/logs"
	"gatewarden/internal/store"
)

// logging règle le niveau de journalisation d'un hôte.
func logging(level host.LogLevel) func(*host.Host) { return func(p *host.Host) { p.Log = level } }

// withRequestLog active le journal des requêtes dans o.
func withRequestLog(o Options) Options {
	o.RequestLog = true
	return o
}

// TestAccessLogConfig : rien de sensible dans la ligne, rien pour un site « off ».
func TestAccessLogConfig(t *testing.T) {
	hosts := []host.Host{
		h(1, "a.fr", protected(host.WAFBlock), membersOnly, banned, logging(host.LogFull)),
		h(2, "b.fr", logging(host.LogStats)),
		h(3, "c.fr", logging(host.LogOff)),
		h(4, "d.fr", logging(host.LogOff), banned),
	}
	o := withRequestLog(withPortal())
	o.CrowdSec = withCrowdSec().CrowdSec
	for _, server := range [][]string{https, plain} {
		s := built(t, o, hosts, server...)
		has(t, s, `"logger_names":{"a.fr":["requests","gatewarden"],"b.fr":["requests"],"d.fr":["gatewarden-only"]}`,
			`"default_logger_name":"requests"`, `"skip_hosts":["c.fr"]`, `"log_skip":true`,
			`{"early":true,"handler":"log_append","key":"gw_site","value":"b.fr"}`)
		if strings.Count(s, `"gw_agent"`) != 1 {
			t.Error("navigateur noté pour un site en statistiques")
		}
		lacks(t, s, `"value":"c.fr"`, `"value":"d.fr"`)
	}
	has(t, built(t, o, hosts, https...), `{"early":true,"handler":"log_append","key":"gw_guards","value":"crowdsec,access,waf"}`)
	s := built(t, o, hosts, "logging", "logs", "requests")
	for _, field := range []string{"request>headers", "request>tls", "resp_headers"} {
		has(t, s, `"`+strings.ReplaceAll(field, ">", `\u003e`)+`":{"filter":"delete"}`)
	}
	// Sans le journal des requêtes, il ne reste que celui de CrowdSec.
	o.RequestLog = false
	for i := range hosts {
		hosts[i].Log = host.LogFull
	}
	data, err := Build(hosts, nil, o)
	if err != nil {
		t.Fatal(err)
	}
	lacks(t, string(data), "gw_site", "requests", "log_append", "log_skip")
}

// TestAccessLogDisabled : un site désactivé réglé sans détail n'en laisse pas sous
// « nom inconnu », sauf si un joker actif sert désormais son nom.
func TestAccessLogDisabled(t *testing.T) {
	off := func(p *host.Host) { p.Enabled = false }
	s := built(t, withRequestLog(Options{}), []host.Host{
		h(1, "off.fr", logging(host.LogOff), off), h(2, "stats.fr", logging(host.LogStats), off), h(3, "full.fr", logging(host.LogFull), off),
		h(4, "*.wild.fr", logging(host.LogFull)), h(5, "a.wild.fr", logging(host.LogOff), off),
	}, https...)
	has(t, s, `"skip_hosts":["off.fr","stats.fr"]`)
}

// TestAccessLogAborted : une réponse interrompue, par le visiteur ou par la cible,
// garde son site et son niveau : sinon un site en statistiques serait détaillé.
func TestAccessLogAborted(t *testing.T) {
	logs := &lockedBuffer{}
	s := serveWith(t, withRequestLog(Options{}), logs, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100000000")
		w.Write(make([]byte, 64<<10))
		w.(http.Flusher).Flush()
		if r.URL.Path == "/panne" {
			panic(http.ErrAbortHandler)
		}
		for r.Context().Err() == nil {
			if _, err := w.Write(make([]byte, 64<<10)); err != nil {
				return
			}
		}
	}), h(1, "stats.fr", logging(host.LogStats), protected(host.WAFBlock)))
	for _, path := range []string{"/panne", "/annule"} {
		ctx, cancel := context.WithCancel(t.Context())
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+s.addr+path, nil)
		req.Host = "stats.fr"
		req.Header.Set("User-Agent", "essai")
		req.Header.Set("Accept", "*/*")
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if path == "/annule" {
			io.ReadFull(resp.Body, make([]byte, 1000))
			cancel()
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		cancel()
	}
	for range 100 { // Caddy écrit la ligne une fois la cible quittée
		if lines, _ := requestLines(t, logs.String()); len(lines) == 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.stop()
	lines, _ := requestLines(t, logs.String())
	for _, path := range []string{"/panne", "/annule"} {
		if l := lines["stats.fr"+path]; l.Site != "stats.fr" || l.Log != "stats" || l.Guards != "waf" || l.passed() != "waf" {
			t.Errorf("%s : %+v", path, l)
		}
	}
}

// logLine est une ligne du journal des requêtes.
type logLine struct {
	Logger, Msg string
	Status      int
	Request     map[string]any
	Site        string  `json:"gw_site"`
	Log         string  `json:"gw_log"`
	Guards      string  `json:"gw_guards"`
	Agent       string  `json:"gw_agent"`
	Member      string  `json:"gw_member"`
	WAF         string  `json:"gw_waf"`
	Cause       string  `json:"gw_cause"`
	CrowdSec    *string `json:"gw_passed_crowdsec"`
	Access      *string `json:"gw_passed_access"`
	Firewall    *string `json:"gw_passed_waf"`
	RespHeaders any     `json:"resp_headers"`
}

// requestLines renvoie les requêtes du journal, par adresse demandée, et le reste.
func requestLines(t *testing.T, text string) (map[string]logLine, string) {
	t.Helper()
	out, other := map[string]logLine{}, ""
	for line := range strings.Lines(text) {
		var l logLine
		if json.Unmarshal([]byte(line), &l) != nil || l.Logger != "http.log.access.requests" {
			other += line
			continue
		}
		key := l.Request["host"].(string) + l.Request["uri"].(string)
		if _, twice := out[key]; twice {
			t.Errorf("deux lignes pour %s", key)
		}
		if l.Request["headers"] != nil || l.Request["tls"] != nil || l.RespHeaders != nil {
			t.Errorf("en-têtes ou TLS gardés : %s", line)
		}
		out[key] = l
	}
	return out, other
}

// passed écrit les protections franchies.
func (l logLine) passed() string {
	var out []string
	for name, v := range map[string]*string{"crowdsec": l.CrowdSec, "access": l.Access, "waf": l.Firewall} {
		if v != nil {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

// TestAccessLogLines : le vrai Caddy dit pour quel site est chaque requête, et
// quelles protections elle a franchies.
func TestAccessLogLines(t *testing.T) {
	// Un faux CrowdSec bannit une seule adresse.
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/stream") && r.URL.Query().Get("startup") == "true" {
			io.WriteString(w, `{"new":[{"id":1,"origin":"cscli","type":"ban","scope":"Ip","value":"203.0.113.9","duration":"4h","scenario":"essai"}],"deleted":[]}`)
			return
		}
		io.WriteString(w, `{"new":null,"deleted":null}`)
	}))
	defer lapi.Close()
	crowdsecLog := filepath.Join(t.TempDir(), "access.log")
	logs := &lockedBuffer{}
	s := serveWith(t, withRequestLog(Options{CrowdSec: &CrowdSec{URL: lapi.URL, Key: "0123456789abcdef", LogFile: crowdsecLog}}), logs,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }),
		h(1, "ok.fr"),
		h(2, "down.fr", func(p *host.Host) { p.TargetPort = 1 }),
		h(3, "block.fr", protected(host.WAFBlock)),
		h(4, "observe.fr", protected(host.WAFObserve)),
		h(5, "cs.fr", banned),
		h(6, "redirect.fr", redirectTo("https://a.fr", false)),
		h(7, "gone.fr", func(p *host.Host) { p.Kind = host.KindNotFound }),
		h(8, "*.wild.fr", logging(host.LogFull)),
		h(9, "off.wild.fr", logging(host.LogOff)),
		h(10, "*.quiet.fr", logging(host.LogOff)),
		h(11, "on.quiet.fr", logging(host.LogStats)),
		h(12, "offcs.fr", logging(host.LogOff), banned),
		h(13, "csdown.fr", banned, func(p *host.Host) { p.TargetPort = 1 }),
	)
	ask := func(name, uri string) string { _, body := s.ask(name, "GET", uri, "", ""); return body }
	for _, name := range []string{"ok.fr", "down.fr", "block.fr", "cs.fr", "gone.fr", "x.wild.fr", "off.wild.fr", "x.quiet.fr", "on.quiet.fr", "offcs.fr", "csdown.fr", "inconnu.fr"} {
		ask(name, "/")
	}
	refused := ask("block.fr", attack)
	ask("observe.fr", attack)
	req, _ := http.NewRequest("GET", "http://"+s.addr+"/", nil)
	req.Host = "redirect.fr"
	if resp, err := http.DefaultTransport.RoundTrip(req); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	req, _ = http.NewRequest("GET", "http://"+s.addr+"/forge", nil)
	req.Host = "ok.fr"
	req.Header.Set("Remote-User", "alice")
	req.Header.Set("Cookie", "secret=1")
	if resp, err := http.DefaultTransport.RoundTrip(req); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	s.stop()
	got, other := requestLines(t, logs.String())
	for _, c := range []struct {
		key    string
		status int
		site   string
		guards string
		passed string
	}{
		{"ok.fr/", 200, "ok.fr", "", ""}, {"ok.fr/forge", 200, "ok.fr", "", ""}, {"down.fr/", 502, "down.fr", "", ""},
		{"block.fr/", 200, "block.fr", "waf", "waf"}, {"block.fr" + attack, 403, "block.fr", "waf", ""},
		{"observe.fr" + attack, 200, "observe.fr", "waf", "waf"}, {"cs.fr/", 200, "cs.fr", "crowdsec", "crowdsec"},
		{"redirect.fr/", 301, "redirect.fr", "", ""}, {"gone.fr/", 404, "gone.fr", "", ""},
		{"x.wild.fr/", 200, "*.wild.fr", "", ""}, {"on.quiet.fr/", 200, "on.quiet.fr", "", ""},
		{"csdown.fr/", 502, "csdown.fr", "crowdsec", "crowdsec"}, {"inconnu.fr/", 404, "", "", ""},
	} {
		l, ok := got[c.key]
		if !ok || l.Status != c.status || l.Site != c.site || l.Guards != c.guards || l.passed() != c.passed || l.Member != "" {
			t.Errorf("%s : %v %+v", c.key, ok, l)
		}
		delete(got, c.key)
	}
	if len(got) != 0 {
		t.Errorf("en trop : %v", got)
	}
	lines, _ := requestLines(t, logs.String())
	if ref := lines["block.fr"+attack].WAF; ref == "" || !strings.Contains(refused, ref) {
		t.Errorf("référence %q, page %q", ref, refused)
	}
	if lines["observe.fr"+attack].WAF == "" || lines["ok.fr/"].Agent != "Mozilla/5.0" || lines["on.quiet.fr/"].Agent != "" {
		t.Errorf("%+v", lines)
	}
	// La cause d'une panne accompagne la requête ; une réponse du site n'en a pas.
	if !strings.Contains(lines["down.fr/"].Cause, "connection refused") || lines["ok.fr/"].Cause != "" || lines["gone.fr/"].Cause != "" {
		t.Errorf("causes : %+v", lines)
	}
	// Une panne de la cible est dite une fois, pas une par journal, avec sa cause.
	if !strings.Contains(other, "connection refused") {
		t.Errorf("cause absente des journaux : %s", other)
	}
	if n := strings.Count(other, `"host":"csdown.fr"`); n != 1 {
		t.Errorf("%d lignes d'erreur : %s", n, other)
	}
	lacks(t, other, "http.log.access")
	// Le fichier que lit CrowdSec garde son contenu.
	data, err := os.ReadFile(crowdsecLog)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	lacks(t, text, "gw_")
	has(t, text, `"host":"cs.fr"`, `"host":"offcs.fr"`, `"User-Agent"`, `"resp_headers"`)
	if strings.Count(text, "\n") != 3 {
		t.Error(text)
	}
}

// TestAccessLogBanned : une adresse bannie est refusée par CrowdSec, avant tout.
func TestAccessLogBanned(t *testing.T) {
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"new":[{"id":1,"origin":"cscli","type":"ban","scope":"Ip","value":"127.0.0.1","duration":"4h","scenario":"essai"}],"deleted":[]}`)
	}))
	defer lapi.Close()
	logs := &lockedBuffer{}
	s := serveWith(t, withRequestLog(Options{CrowdSec: &CrowdSec{URL: lapi.URL, Key: "0123456789abcdef", LogFile: filepath.Join(t.TempDir(), "a.log")}}), logs,
		http.NotFoundHandler(), h(1, "a.fr", protected(host.WAFBlock), banned))
	code := 0
	for i := 0; i < 50 && code != http.StatusForbidden; i++ { // la liste arrive peu après le démarrage
		code, _ = s.ask("a.fr", "GET", "/"+strings.Repeat("x", i), "", "")
	}
	s.stop()
	lines, _ := requestLines(t, logs.String())
	for _, l := range lines {
		if l.Status == http.StatusForbidden && l.Guards == "crowdsec,waf" && l.passed() == "" {
			return
		}
	}
	t.Fatalf("%d %+v", code, lines)
}

// TestAccessLogMember : le membre n'est noté que si le portail l'a dit, et se
// connecter n'est un refus d'aucune protection.
func TestAccessLogMember(t *testing.T) {
	t.Run("seul", func(t *testing.T) { accessLogMember(t, "access") })
	t.Run("avec le pare-feu", func(t *testing.T) { accessLogMember(t, "access,waf", protected(host.WAFBlock)) })
}

// accessLogMember suit un visiteur puis un membre ; all sont les protections
// franchies par une requête servie.
func accessLogMember(t *testing.T, all string, change ...func(*host.Host)) {
	b := newAccessBench(t, func(http.ResponseWriter, *http.Request) {}, change...)
	anonymous := &visitor{b, map[string]map[string]string{}}
	anonymous.do(anonymous.request("GET", "a.fr", "/anonyme", nil, "Remote-User", "alice"))
	anonymous.do(anonymous.request("GET", "a.fr", "/api/libre", nil, "Remote-User", "alice"))
	anonymous.do(anonymous.request("GET", "nu.fr", "/public", nil, "Remote-User", "alice"))
	v := b.signIn()
	v.get("a.fr", "/membre")
	v.do(v.request("GET", "a.fr", "/encore", nil))
	b.portal.Close()
	v.do(v.request("GET", "a.fr", "/panne", nil))
	b.site.stop()
	seen := map[string]logLine{}
	for line := range strings.Lines(b.logs.String()) {
		var l logLine
		if json.Unmarshal([]byte(line), &l) == nil && l.Logger == "http.log.access.requests" {
			path, _, _ := strings.Cut(l.Request["uri"].(string), "?")
			seen[path] = l // la dernière
		}
	}
	for _, c := range []struct {
		path           string
		status         int
		passed, member string
	}{
		{"/anonyme", 302, "", ""}, {"/api/libre", 200, all, ""}, {"/public", 200, "", ""},
		{"/encore", 200, all, "alice"}, {"/.gatewarden/auth", 303, all, ""}, {"/panne", 502, "", ""},
	} {
		if l, ok := seen[c.path]; !ok || l.Status != c.status || l.passed() != c.passed || l.Member != c.member {
			t.Errorf("%s : %v %+v", c.path, ok, l)
		}
	}
}

// TestLogThroughput mesure le coût de chaque niveau, base comprise, avec BENCH=1
// seulement.
func TestLogThroughput(t *testing.T) {
	if os.Getenv("BENCH") == "" {
		t.Skip("mesure : BENCH=1")
	}
	db, err := logs.Open(filepath.Join(t.TempDir(), "logs.db"))
	if err != nil {
		t.Fatal(err)
	}
	l := logs.New(db, logs.Options{Settings: store.LogSettings{Days: 30, SizeMiB: 500}})
	defer l.Close()
	s := serveWith(t, withRequestLog(Options{}), l, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		h(1, "off.fr", logging(host.LogOff)), h(2, "stats.fr", logging(host.LogStats)), h(3, "full.fr", logging(host.LogFull)))
	for _, name := range []string{"off.fr", "stats.fr", "full.fr", "off.fr", "stats.fr", "full.fr"} {
		hammer(t, name, func() *http.Request {
			req, _ := http.NewRequest("GET", "http://"+s.addr+"/chemin/de/page?q=recherche&page=2", nil)
			req.Host = name
			req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
			return req
		})
	}
	status, err := l.Status(t.Context())
	t.Logf("%+v %v", status, err)
}
