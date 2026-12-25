package caddycfg

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
	dir  string // dossier temporaire de Caddy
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
	// À part : Caddy recrée au besoin son dossier de données, pas celui-ci.
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	e.Env = []string{"TMPDIR=" + tmp}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := e.Start(ctx, data); err != nil {
		t.Fatal(err)
	}
	stop := func() { e.Stop(context.Background()) }
	t.Cleanup(stop)
	return site{t, addr, stop, tmp}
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

// noise renvoie n octets au hasard, toujours les mêmes.
func noise(n int) string {
	data := make([]byte, n)
	rand.NewChaCha8([32]byte{}).Read(data)
	return string(data)
}

// numbers renvoie un tableau JSON de n nombres.
func numbers(n int) string { return "[1" + strings.Repeat(",1", n-1) + "]" }

// field renvoie un formulaire multipart d'un seul champ, qui n'est pas un fichier,
// de n octets.
func field(n int) string {
	return "--x\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n" + strings.Repeat("bonjour ", n/8) + "\r\n--x--\r\n"
}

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
		{"binary.fr", "POST", "/", bin, noise(2 << 20), 200},
		{"binary.fr", "POST", "/", "Application/Octet-Stream", noise(60 << 10), 200},
		{"binary.fr", "POST", "/", "image/jpeg", noise(300 << 10), 200},
		{"binary.fr", "POST", "/", "Video/MP4", noise(300 << 10), 200},
		{"binary.fr", "POST", "/", "audio/x-wav", noise(300 << 10), 200},
		{"binary.fr", "POST", attack, "image/jpeg", "abc", 403},
		{"binary.fr", "POST", "/", "image/", `q=1' OR '1'='1`, 403},
		{"binary.fr", "POST", "/", "text/image/jpeg", `q=1' OR '1'='1`, 403},
		{"block.fr", "POST", "/", "image/jpeg", "abc", 403},
		{"binary.fr", "POST", "/", js, `{"q":"1' OR '1'='1"}`, 403},
		{"binary.fr", "POST", "/", "application/octet-streams", `q=1' OR '1'='1`, 403},
		{"block.fr", "POST", "/", js, numbers(4900), 200},
		{"block.fr", "POST", "/", js, `["1' OR '1'='1",` + numbers(4900) + `]`, 403},
		{"block.fr", "POST", "/", js, numbers(6000), 400},
		{"block.fr", "POST", "/", "", big, 403},
		{"block.fr", "POST", "/", form, field(200 << 10), 200},
		{"block.fr", "POST", "/", form, field(3 << 20), 413},
		{"body.fr", "POST", "/", form, field(2 << 20), 200},
		{"observe.fr", "POST", "/", form, field(3 << 20), 200},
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
		if refused := code == 400 || code == 403 || code == 413; refused != strings.Contains(body, "Référence : ") {
			t.Errorf("%s %s : page %q", tc.domain, tc.path, body)
		}
	}
}

// TestWAFExpect : « Expect: 100-continue », que caméras et curl envoient avant un gros
// corps, est accepté ; toute autre valeur, et les autres en-têtes interdits, non.
func TestWAFExpect(t *testing.T) {
	s := serve(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }),
		h(1, "a.fr", protected(host.WAFBlock)))
	for _, tc := range []struct {
		name    string
		headers http.Header
		want    int
	}{
		{"normal", http.Header{"Expect": {"100-continue"}}, 200},
		{"majuscules", http.Header{"Expect": {"100-Continue"}}, 200},
		{"double", http.Header{"Expect": {"100-continue", "100-continue"}}, 403},
		{"avec un en-tête interdit", http.Header{"Expect": {"100-continue"}, "Proxy": {"x"}}, 403},
		{"en-tête interdit seul", http.Header{"Proxy": {"x"}}, 403},
	} {
		req, _ := http.NewRequest("POST", "http://"+s.addr+"/", strings.NewReader(`{"a":1}`))
		req.Host = "a.fr"
		req.Header = tc.headers
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s : %d, attendu %d", tc.name, resp.StatusCode, tc.want)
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
			// Ce qu'envoie sendBeacon, des mesures d'audience ; son contenu reste analysé.
			{"texte brut", "POST", "/", "text/plain;charset=UTF-8", `{"d":"a.fr","u":"https://a.fr/","w":412}`, 0},
			{"injection en texte brut", "POST", "/", "text/plain;charset=UTF-8", `{"d":"1' OR '1'='1' UNION SELECT password FROM users--"}`, 942100},
			{"type voisin", "POST", "/", "text/plainx", "abc", 920420},
			{"injection", "GET", attack, "", "", 942100},
			{"méthode", "DELETE", "/", "", "", 911100},
			{"taille", "POST", "/", js, `{"q":"` + strings.Repeat("ab ", 700000) + `"}`, 1001},
			{"texte trop gros", "POST", "/", "text/xml", "<a>" + strings.Repeat("ab ", 700000) + "</a>", 1001},
			{"champ trop gros", "POST", "/", "multipart/form-data; boundary=x", field(3 << 20), 1001},
			{"trop de valeurs", "POST", "/", js, numbers(6000), 200005},
			{"JSON illisible", "POST", "/", js, `{"a"`, 200002},
			{"image", "POST", "/", "Image/JPEG; q=secret", "abc", 920420},
			{"jeu de caractères", "POST", "/", js + "; charset=utf-7", `{"a":1}`, 920480},
		} {
			before := len(events.Recent())
			_, body := s.ask(domain, tc.method, tc.path, tc.contentType, tc.body)
			// Le journal arrive par un tube, après la réponse, et la règle parfois
			// après le refus.
			explained := func() bool {
				recent := events.Recent()
				return len(recent) > before && slices.ContainsFunc(recent[0].Rules, func(r waf.Rule) bool { return r.ID == tc.rule })
			}
			for deadline := time.Now().Add(2 * time.Second); tc.rule != 0 && !explained() && time.Now().Before(deadline); {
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
			// Le type est noté sans ses paramètres, que le visiteur choisit.
			want, _, _ := strings.Cut(strings.ToLower(tc.contentType), ";")
			for deadline := time.Now().Add(2 * time.Second); e.Type != want && time.Now().Before(deadline); e = events.Recent()[0] {
				time.Sleep(5 * time.Millisecond)
			}
			if e.Type != want {
				t.Errorf("%s, %s : type %q, attendu %q", domain, tc.name, e.Type, want)
			}
			if !explained() || e.Host != domain || e.Blocked != (domain == "a.block.fr") || e.Blocked != strings.Contains(body, e.Ref) {
				t.Errorf("%s, %s : %+v ; page %q", domain, tc.name, e, body)
			}
		}
	}
}

// TestWAFBodyMemory : un visiteur ne peut pas épuiser la mémoire avec de gros corps.
// Le plafond des fichiers, 100 Mio, ne vaut que pour de vrais fichiers.
func TestWAFBodyMemory(t *testing.T) {
	s := serve(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }),
		h(1, "block.fr", protected(host.WAFBlock)), h(2, "observe.fr", protected(host.WAFObserve)))
	const size, form = 60 << 20, "multipart/form-data; boundary=x"
	text := strings.Repeat("bonjour ", size/8)
	part := func(headers string) string { return "--x\r\n" + headers + "\r\n\r\n" + text + "\r\n--x--\r\n" }
	s.ask("block.fr", "GET", "/", "", "")
	before := peakMiB(t, s)
	for name, c := range map[string][2]string{
		"JSON":                {"application/json", `{"a":"` + text + `"}`},
		"sans type":           {"", text},
		"champ":               {form, part(`Content-Disposition: form-data; name="f"`)},
		"nom de fichier vide": {form, part(`Content-Disposition: form-data; name="f"; filename=""`)},
		"faux nom de fichier": {form, part(`Content-Disposition: form-data; name="f"; x="; filename=\"a\""`)},
		"deux dispositions":   {form, part("Content-Disposition: form-data; name=\"f\"\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"")},
		"parties vides":       {form, strings.Repeat("--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\r\n\r\n", 20000) + "--x--\r\n"},
	} {
		for _, domain := range []string{"block.fr", "observe.fr"} {
			var wait sync.WaitGroup
			for range 3 {
				wait.Go(func() {
					code, _ := s.ask(domain, "POST", "/", c[0], c[1])
					// Sans type, CRS refuse dès les en-têtes.
					if refused := code == 413 || code == 403; refused != (domain == "block.fr") {
						t.Errorf("%s, %s : %d", domain, name, code)
					}
				})
			}
			wait.Wait()
			if peak := peakMiB(t, s); peak-before > 150 {
				t.Fatalf("%s, %s : de %d à %d Mio", domain, name, before, peak)
			}
		}
	}
}

// peakMiB renvoie le plus de mémoire que Caddy ait occupé.
func peakMiB(t *testing.T, s site) int {
	t.Helper()
	files, _ := filepath.Glob("/proc/[0-9]*/environ")
	for _, file := range files {
		// Le processus se reconnaît à son dossier temporaire.
		if env, _ := os.ReadFile(file); !strings.Contains(string(env), "TMPDIR="+s.dir) {
			continue
		}
		data, _ := os.ReadFile(filepath.Join(filepath.Dir(file), "status"))
		if _, rest, ok := strings.Cut(string(data), "VmHWM:"); ok {
			var kib int
			fmt.Sscan(rest, &kib)
			return kib >> 10
		}
	}
	t.Fatal("processus Caddy introuvable")
	return 0
}

// TestWAFKeepsUpstreamErrors : un WAF actif n'empêche pas de voir dans les journaux
// qu'une cible, même d'un autre site, est en panne.
func TestWAFKeepsUpstreamErrors(t *testing.T) {
	var logs lockedBuffer
	s := serveWith(t, Options{}, &logs, http.NotFoundHandler(),
		h(1, "waf.fr", protected(host.WAFBlock)), h(2, "down.fr", func(p *host.Host) { p.TargetPort = 1 }))
	if code, body := s.ask("down.fr", "GET", "/", "", ""); code != 502 || body != "" {
		t.Errorf("%d %q", code, body)
	}
	s.ask("waf.fr", "GET", attack, "", "")
	s.stop()
	text := logs.String()
	if !strings.Contains(text, `"http.log.error`) || !strings.Contains(text, "connection refused") {
		t.Errorf("panne absente du journal : %.2000s", text)
	}
	for line := range strings.Lines(text) {
		if strings.Contains(line, `"http.log.error`) && strings.Contains(line, "waf.fr") {
			t.Errorf("requête refusée recopiée : %s", line)
		}
	}
}

// lockedBuffer est un tampon que Caddy et le test partagent.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestWAFWithoutDisk : sans disque, les requêtes ordinaires passent ; un envoi de
// fichier échoue, et le journal le dit.
func TestWAFWithoutDisk(t *testing.T) {
	var logs lockedBuffer
	s := serveWith(t, Options{}, &logs, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), h(1, "a.fr", protected(host.WAFObserve)))
	if err := os.Remove(s.dir); err != nil {
		t.Fatal(err)
	}
	if code, _ := s.ask("a.fr", "POST", "/", "application/json", `{"q":"`+strings.Repeat("a ", 400<<10)+`"}`); code != 200 {
		t.Errorf("JSON : %d", code)
	}
	upload := "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n" + strings.Repeat("a", 3<<20) + "\r\n--x--\r\n"
	if code, _ := s.ask("a.fr", "POST", "/", "multipart/form-data; boundary=x", upload); code != 500 {
		t.Errorf("fichier : %d", code)
	}
	s.stop() // le journal n'est complet qu'une fois Caddy arrêté
	if !strings.Contains(logs.String(), "failed to append request body") {
		t.Error("échec absent du journal")
	}
}

// TestBlockedPage : un navigateur a une page, une application un texte, avec la référence
// du journal ; rien de ce qu'a envoyé le visiteur n'y figure.
func TestBlockedPage(t *testing.T) {
	events := waf.NewCollector(500, io.Discard)
	s := serveWith(t, Options{}, events, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), h(1, "a.fr", protected(host.WAFBlock)))
	for accept, want := range map[string]string{
		"text/html,application/xhtml+xml,*/*;q=0.8": "text/html; charset=utf-8",
		"application/json":                          "text/plain; charset=utf-8",
		"*/*":                                       "text/plain; charset=utf-8",
	} {
		req, _ := http.NewRequest("GET", "http://"+s.addr+attack+"&x=%3Cscript%3Eforge", nil)
		req.Host = "a.fr"
		req.Header.Set("Accept", accept)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		body := string(data)
		if resp.StatusCode != 403 || resp.Header.Get("Content-Type") != want || resp.Header.Get("Vary") != "Accept" || resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s : %d %v", accept, resp.StatusCode, resp.Header)
		}
		known := func() bool {
			return slices.ContainsFunc(events.Recent(), func(e waf.Event) bool { return strings.Contains(body, e.Ref) })
		}
		for deadline := time.Now().Add(2 * time.Second); !known() && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		if !known() || strings.Contains(body, "forge") || strings.Contains(body, "{http.") {
			t.Errorf("%s : %s", accept, body)
		}
		if strings.HasPrefix(want, "text/html") && !strings.Contains(body, "place-content: center;") {
			t.Error("styles abîmés par les remplacements de Caddy")
		}
	}
}
