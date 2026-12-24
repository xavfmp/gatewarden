package caddycfg

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/engine"
	"gatewarden/internal/host"
	"gatewarden/internal/waf"
)

// protected règle le WAF d'un hôte, puis applique change.
func protected(mode host.WAFMode, change ...func(*host.Security)) func(*host.Host) {
	return func(p *host.Host) {
		p.Security = host.DefaultSecurity()
		p.WAF = mode
		for _, c := range change {
			c(&p.Security)
		}
	}
}

// directives renvoie les directives du WAF de p.
func directives(p host.Host) string { return wafHandler(p.Security)["directives"].(string) }

// TestWAFAbsentWhenOff : désactivé, le WAF ne laisse aucune trace.
func TestWAFAbsentWhenOff(t *testing.T) {
	data, err := Build([]host.Host{h(1, "a.fr", protected(host.WAFOff))}, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	lacks(t, string(data), `"waf"`, "Sec", `"errors"`)
}

// TestWAFShared : deux sites réglés de la même façon ont les mêmes directives, à
// l'octet près : Coraza n'en garde alors qu'une instance.
func TestWAFShared(t *testing.T) {
	a := h(1, "a.fr", protected(host.WAFBlock))
	b := h(2, "b.fr", protected(host.WAFBlock), func(p *host.Host) { p.TargetHost, p.HSTS = "autre", true })
	if directives(a) != directives(b) {
		t.Fatal("directives différentes")
	}
	lacks(t, directives(a), "a.fr", "app")
}

// TestWAFHandlerOrder : le WAF passe avant la cible, en HTTPS et en HTTP.
func TestWAFHandlerOrder(t *testing.T) {
	hosts := []host.Host{h(1, "a.fr", protected(host.WAFBlock))}
	for _, server := range [][]string{https, plain} {
		s := built(t, opts, hosts, server...)
		waf, target := strings.Index(s, `"handler":"waf"`), strings.Index(s, `"handler":"reverse_proxy"`)
		if waf < 0 || target < waf {
			t.Errorf("%s : waf %d, cible %d", server[3], waf, target)
		}
	}
}

// TestWAFOnlyOnTarget : une requête redirigée vers HTTPS n'est pas analysée.
func TestWAFOnlyOnTarget(t *testing.T) {
	hosts := []host.Host{h(1, "a.fr", protected(host.WAFBlock), func(p *host.Host) { p.ForceHTTPS = true })}
	lacks(t, built(t, opts, hosts, append(plain, "routes")...), `"waf"`)
}

// site est un Caddy qui sert le résultat de Build, en HTTP sur un port libre.
type site struct {
	t    *testing.T
	addr string
	stop func()
}

// serve lance un vrai Caddy pour hosts, relayés vers target.
func serve(t *testing.T, target http.Handler, hosts ...host.Host) site {
	return serveWith(t, Options{}, io.Discard, target, hosts...)
}

// serveWith est serve, avec les options o et les journaux de Caddy dans logs.
func serveWith(t *testing.T, o Options, logs io.Writer, target http.Handler, hosts ...host.Host) site {
	t.Helper()
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Fatal("le binaire caddy est requis : lancer sh scripts/test.sh")
	}
	upstream := httptest.NewServer(target)
	t.Cleanup(upstream.Close)
	var port int
	fmt.Sscanf(upstream.Listener.Addr().String(), "127.0.0.1:%d", &port)
	for i := range hosts {
		hosts[i].TLS, hosts[i].HTTP3 = host.TLSNone, false
		hosts[i].TargetHost = "127.0.0.1"
		if hosts[i].TargetPort == 8080 {
			hosts[i].TargetPort = port
		}
	}
	dir := t.TempDir()
	socket := filepath.Join(dir, "admin.sock")
	o.AdminSocket, o.DataDir = socket, dir
	data, err := Build(hosts, nil, o)
	if err != nil {
		t.Fatal(err)
	}
	// Seul le serveur HTTP est gardé, sur un port libre.
	probe := httptest.NewServer(nil)
	addr := probe.Listener.Addr().String()
	probe.Close()
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	servers := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)
	delete(servers, "https")
	servers["http"].(map[string]any)["listen"] = []string{addr}
	servers["http"].(map[string]any)["automatic_https"] = map[string]any{"disable": true}
	data, _ = json.Marshal(cfg)
	e := engine.New(bin, socket)
	e.Stderr = logs
	e.Env = []string{"TMPDIR=" + dir}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := e.Start(ctx, data); err != nil {
		t.Fatal(err)
	}
	stop := func() { e.Stop(context.Background()) }
	t.Cleanup(stop)
	return site{t, addr, stop}
}

// ask envoie une requête au site domain et renvoie le statut et le corps.
func (s site) ask(domain, method, path, contentType, body string) (int, string) {
	s.t.Helper()
	req, err := http.NewRequest(method, "http://"+s.addr+path, strings.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	req.Host = domain
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept", "*/*")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

// attack est une injection SQL, reconnue par la règle 942100.
const attack = "/?q=1%27%20OR%20%271%27=%271"

// TestWAFSettings : chaque réglage a l'effet annoncé dans un vrai Caddy, et sur
// son site seulement.
func TestWAFSettings(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	})
	set := func(change func(*host.Security)) func(*host.Host) { return protected(host.WAFBlock, change) }
	s := serve(t, ok,
		h(1, "off.fr", protected(host.WAFOff)),
		h(2, "observe.fr", protected(host.WAFObserve)),
		h(3, "block.fr", protected(host.WAFBlock)),
		h(4, "methods.fr", set(func(s *host.Security) { s.WAFMethods = true })),
		h(5, "binary.fr", set(func(s *host.Security) { s.WAFBinary = true })),
		h(6, "body.fr", set(func(s *host.Security) { s.WAFBodyMiB = 3 })),
		h(7, "file.fr", set(func(s *host.Security) { s.WAFFileMiB = 2 })),
		h(8, "except.fr", set(func(s *host.Security) { s.WAFExclusions = []int{942100} })),
		h(9, "down.fr", protected(host.WAFBlock), func(p *host.Host) { p.TargetPort = 1 }),
	)
	const js, bin, form = "application/json", "application/octet-stream", "multipart/form-data; boundary=x"
	big := `{"q":"` + strings.Repeat("bonjour le monde ", (2<<20)/17) + `"}`
	upload := "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n" + strings.Repeat("a", 3<<20) + "\r\n--x--\r\n"
	for _, tc := range []struct {
		domain, method, path, contentType, body string
		want                                    int
	}{
		{"off.fr", "GET", attack, "", "", 200},
		{"observe.fr", "GET", attack, "", "", 200},
		{"observe.fr", "PUT", "/", js, `{"a"`, 200},
		{"observe.fr", "POST", "/", js, big, 200},
		{"block.fr", "GET", attack, "", "", 403},
		{"block.fr", "GET", "/?q=bonjour", "", "", 200},
		{"block.fr", "POST", "/", js, `{"a":1}`, 200},
		{"block.fr", "PUT", "/", js, `{"a":1}`, 403},
		{"block.fr", "POST", "/", bin, "abc", 403},
		{"block.fr", "POST", "/", js, big, 413},
		{"block.fr", "POST", "/", form, upload, 200},
		{"methods.fr", "PUT", "/", js, `{"a":1}`, 200},
		{"methods.fr", "DELETE", "/", "", "", 200},
		{"methods.fr", "PATCH", "/", js, `{"a":1}`, 200},
		{"methods.fr", "PUT", attack, js, `{"a":1}`, 403},
		{"binary.fr", "POST", "/", bin, "abc", 200},
		{"binary.fr", "POST", attack, bin, "abc", 403},
		{"binary.fr", "PUT", "/", bin, "abc", 403},
		{"body.fr", "POST", "/", js, big, 200},
		{"file.fr", "POST", "/", form, upload, 413},
		{"except.fr", "GET", attack, "", "", 200},
		{"except.fr", "GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "", "", 403},
		{"down.fr", "GET", "/", "", "", 502},
	} {
		code, body := s.ask(tc.domain, tc.method, tc.path, tc.contentType, tc.body)
		if code != tc.want {
			t.Errorf("%s %s %.20s %s : %d, attendu %d", tc.domain, tc.method, tc.path, tc.contentType, code, tc.want)
		}
		// Un refus du WAF donne une référence ; une cible en panne, non.
		if refused := code == 403 || code == 413; refused != strings.Contains(body, "Référence : ") {
			t.Errorf("%s %s : page %q", tc.domain, tc.path, body)
		}
	}
}

// TestWAFDoesNotHoldResponses : une réponse en flux arrive au fur et à mesure.
func TestWAFDoesNotHoldResponses(t *testing.T) {
	s := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "un\n")
		w.(http.Flusher).Flush()
		time.Sleep(2 * time.Second)
		io.WriteString(w, "deux\n")
	}), h(1, "a.fr", protected(host.WAFBlock)))
	req, _ := http.NewRequest("GET", "http://"+s.addr+"/", nil)
	req.Host = "a.fr"
	begin := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, 3)
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "un\n" {
		t.Fatalf("%q %v", first, err)
	}
	if d := time.Since(begin); d > time.Second {
		t.Fatalf("premier morceau après %v", d)
	}
}

// TestCaddyAcceptsWAF : aucune combinaison d'options n'est refusée par Caddy.
func TestCaddyAcceptsWAF(t *testing.T) {
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Fatal("le binaire caddy est requis : lancer sh scripts/test.sh")
	}
	var hosts []host.Host
	for i := range 8 {
		mode := host.WAFBlock
		if i&4 != 0 {
			mode = host.WAFObserve
		}
		hosts = append(hosts, h(int64(i+1), fmt.Sprintf("h%d.fr", i), protected(mode, func(s *host.Security) {
			s.WAFMethods, s.WAFBinary = i&1 != 0, i&2 != 0
			s.WAFBodyMiB, s.WAFFileMiB = 16, 1024
			s.WAFExclusions = []int{911100, 920350, 944999} // la dernière n'existe pas
		})))
	}
	dir := t.TempDir()
	data, err := Build(hosts, nil, Options{AdminSocket: filepath.Join(dir, "s"), DataDir: dir})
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

// TestWAFEvents : chaque refus, et chaque refus évité en observation, donne un
// événement au nom du site, avec la référence montrée au visiteur ; une requête
// normale n'en donne pas.
func TestWAFEvents(t *testing.T) {
	events := waf.NewCollector(500, io.Discard)
	s := serveWith(t, Options{}, events, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		h(1, "observe.fr", protected(host.WAFObserve)), h(2, "*.block.fr", protected(host.WAFBlock)))
	const js = "application/json"
	for _, domain := range []string{"observe.fr", "a.block.fr"} {
		for _, tc := range []struct {
			name, method, path, contentType, body string
			rule                                  int // 0 : aucun événement
		}{
			{"normale", "GET", "/?q=bonjour", "", "", 0},
			{"JSON", "POST", "/", js + "; charset=utf-8", `{"a":1}`, 0},
			{"injection", "GET", attack, "", "", 942100},
			{"méthode", "DELETE", "/", "", "", 911100},
			{"taille", "POST", "/", js, `{"q":"` + strings.Repeat("ab ", 700000) + `"}`, 1001},
			{"texte trop gros", "POST", "/", "text/xml", "<a>" + strings.Repeat("ab ", 700000) + "</a>", 1001},
			{"JSON illisible", "POST", "/", js, `{"a"`, 200002},
			{"jeu de caractères", "POST", "/", js + "; charset=utf-7", `{"a":1}`, 920480},
		} {
			before := len(events.Recent())
			_, body := s.ask(domain, tc.method, tc.path, tc.contentType, tc.body)
			// Le journal arrive par un tube, après la réponse.
			deadline := time.Now().Add(2 * time.Second)
			for tc.rule != 0 && len(events.Recent()) == before && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if tc.rule == 0 {
				time.Sleep(100 * time.Millisecond)
			}
			recent := events.Recent()
			if n := len(recent) - before; (tc.rule == 0) != (n == 0) || n > 1 {
				t.Errorf("%s, %s : %d événements", domain, tc.name, n)
				continue
			}
			if tc.rule == 0 {
				continue
			}
			e := recent[0]
			found := false
			for _, r := range e.Rules {
				found = found || r.ID == tc.rule
			}
			if !found || e.Host != domain || e.Blocked != (domain == "a.block.fr") || e.Blocked != strings.Contains(body, e.Ref) {
				t.Errorf("%s, %s : %+v ; page %q", domain, tc.name, e, body)
			}
		}
	}
}
