package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// freeAddr réserve puis libère une adresse locale.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// config renvoie une configuration qui écoute sur addr avec le handler donné.
func config(socket, addr string, handler map[string]any) []byte {
	data, _ := json.Marshal(map[string]any{
		"admin": map[string]any{"listen": "unix/" + socket},
		"apps": map[string]any{"http": map[string]any{"servers": map[string]any{"s": map[string]any{
			"listen": []string{addr},
			"routes": []any{map[string]any{"handle": []any{handler}}},
		}}}},
	})
	return data
}

// says répond toujours body.
func says(body string) map[string]any {
	return map[string]any{"handler": "static_response", "body": body}
}

// start lance un moteur répondant « un » et l'arrête en fin de test.
func start(t *testing.T) (e *Engine, socket, addr string) {
	t.Helper()
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Fatal("le binaire caddy est requis : lancer sh scripts/test.sh")
	}
	socket = filepath.Join(t.TempDir(), "run", "admin.sock")
	addr = freeAddr(t)
	e = New(bin, socket)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := e.Start(ctx, config(socket, addr, says("un"))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		e.Stop(ctx)
	})
	return e, socket, addr
}

// apply charge cfg avec un délai de 10 s.
func apply(e *Engine, cfg []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return e.Apply(ctx, cfg)
}

// request interroge addr. Une connexion ouverte à l'instant d'un changement peut tomber sur
// l'ancien serveur, qui se ferme : un navigateur réessaie, request aussi, une fois.
func request(t *testing.T, c *http.Client, addr string) *http.Response {
	t.Helper()
	resp, err := c.Get("http://" + addr + "/")
	if err != nil {
		resp, err = c.Get("http://" + addr + "/")
	}
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// get lit la réponse d'une nouvelle connexion à addr.
func get(t *testing.T, addr string) string {
	t.Helper()
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp := request(t, c, addr)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body)
}

// TestStartAndApply : la configuration initiale sert, puis la nouvelle.
func TestStartAndApply(t *testing.T) {
	e, socket, addr := start(t)
	if !e.Running() || get(t, addr) != "un" {
		t.Fatal("configuration initiale non servie")
	}
	if err := apply(e, config(socket, addr, says("deux"))); err != nil {
		t.Fatal(err)
	}
	if got := get(t, addr); got != "deux" {
		t.Fatal(got)
	}
}

// TestRejectedKeepsPrevious : un refus est signalé et rien ne change.
func TestRejectedKeepsPrevious(t *testing.T) {
	e, socket, addr := start(t)
	err := apply(e, config(socket, addr, map[string]any{"handler": "nexistepas"}))
	var rejected *RejectedError
	if !errors.As(err, &rejected) || rejected.Message == "" {
		t.Fatalf("erreur : %v", err)
	}
	if got := get(t, addr); got != "un" {
		t.Fatal(got)
	}
}

// TestApplyDoesNotWaitForOpenRequests : une réponse sans fin (SSE, long
// téléchargement) ne bloque pas un changement, et n'est pas coupée.
func TestApplyDoesNotWaitForOpenRequests(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(w, "%d\n", i); err != nil || r.Context().Err() != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(100 * time.Millisecond)
		}
	}))
	defer upstream.Close()
	defer upstream.CloseClientConnections()
	e, socket, addr := start(t)
	relay := map[string]any{"handler": "reverse_proxy", "flush_interval": -1,
		"upstreams": []any{map[string]any{"dial": upstream.Listener.Addr().String()}}}
	if err := apply(e, config(socket, addr, relay)); err != nil {
		t.Fatal(err)
	}
	resp := request(t, http.DefaultClient, addr)
	defer resp.Body.Close()
	lines := bufio.NewReader(resp.Body)
	if _, err := lines.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	if err := apply(e, config(socket, addr, says("deux"))); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(begin); d > 3*time.Second {
		t.Fatalf("chargement bloqué %v", d)
	}
	if got := get(t, addr); got != "deux" {
		t.Fatal(got)
	}
	// La réponse en cours continue après le changement.
	for range 20 {
		if _, err := lines.ReadString('\n'); err != nil {
			t.Fatalf("réponse coupée : %v", err)
		}
	}
}

// TestDoneOnCrash : la mort de Caddy est signalée.
func TestDoneOnCrash(t *testing.T) {
	e, _, _ := start(t)
	e.cmd.Process.Kill()
	select {
	case <-e.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done non fermé")
	}
	if e.Running() {
		t.Fatal("toujours en marche")
	}
}

// TestStaleSocket : une socket laissée par un arrêt brutal n'empêche pas de démarrer.
func TestStaleSocket(t *testing.T) {
	bin, _ := exec.LookPath("caddy")
	socket := filepath.Join(t.TempDir(), "admin.sock")
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e := New(bin, socket)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := e.Start(ctx, config(socket, freeAddr(t), says("un"))); err != nil {
		t.Fatal(err)
	}
	e.Stop(ctx)
}

// TestEnv : l'environnement demandé parvient à Caddy, en plus du sien.
func TestEnv(t *testing.T) {
	bin, _ := exec.LookPath("caddy")
	socket, addr := filepath.Join(t.TempDir(), "admin.sock"), freeAddr(t)
	e := New(bin, socket)
	e.Env = []string{"GW_ESSAI=reçu"}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := e.Start(ctx, config(socket, addr, says("{env.GW_ESSAI} {env.PATH}"))); err != nil {
		t.Fatal(err)
	}
	defer e.Stop(ctx)
	if got, want := get(t, addr), "reçu "+os.Getenv("PATH"); got != want {
		t.Fatalf("%q, attendu %q", got, want)
	}
}

// residentMiB renvoie la mémoire résidente du processus Caddy, en Mio.
func residentMiB(t *testing.T, e *Engine) int {
	t.Helper()
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", e.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		var kib int
		if n, _ := fmt.Sscanf(line, "VmRSS: %d kB", &kib); n == 1 {
			return kib >> 10
		}
	}
	t.Fatal("VmRSS absent")
	return 0
}

// TestWAFMemory : changer un réglage du WAF ne fait pas grossir Caddy à chaque
// fois. La recherche de motifs de coraza-wasilibs perdait 60 Mio par changement
// (voir caddy/wasi).
func TestWAFMemory(t *testing.T) {
	e, socket, addr := start(t)
	var early int
	for i := range 15 {
		waf := map[string]any{"handler": "waf", "load_owasp_crs": true, "directives": fmt.Sprintf(
			"Include @coraza.conf-recommended\nInclude @crs-setup.conf.example\nInclude @owasp_crs/*.conf\nSecRuleRemoveById %d", 942100+i)}
		if err := apply(e, config(socket, addr, waf)); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			early = residentMiB(t, e)
		}
	}
	if late := residentMiB(t, e); late-early > 150 {
		t.Fatalf("de %d à %d Mio en 13 changements", early, late)
	}
}

// TestCrowdSecInfo : Caddy dit combien d'adresses il refuse, et s'il a lu la
// liste ; sans CrowdSec, une erreur.
func TestCrowdSecInfo(t *testing.T) {
	const decision = `{"duration":"1h","id":1,"origin":"cscli","scenario":"essai","scope":"Ip","type":"ban","value":"198.51.100.7"}`
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"new":[%s],"deleted":[]}`, decision)
	}))
	defer lapi.Close()
	e, socket, addr := start(t)
	if _, _, err := e.CrowdSecInfo(t.Context()); err == nil {
		t.Error("pas d'erreur sans CrowdSec")
	}
	with := func(url string) []byte {
		var cfg map[string]any
		json.Unmarshal(config(socket, addr, map[string]any{"handler": "crowdsec"}), &cfg)
		cfg["apps"].(map[string]any)["crowdsec"] = map[string]any{"api_url": url, "api_key": "k", "ticker_interval": "15s", "enable_streaming": true}
		data, _ := json.Marshal(cfg)
		return data
	}
	for url, want := range map[string]int{lapi.URL: 1, "http://127.0.0.1:1": 0} {
		if err := apply(e, with(url)); err != nil {
			t.Fatal(err)
		}
		var active int
		var populated bool
		var err error
		for range 40 {
			if active, populated, err = e.CrowdSecInfo(t.Context()); active == 1 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil || active != want || populated != (want == 1) {
			t.Errorf("%s : %d %v %v", url, active, populated, err)
		}
	}
}

// TestStdout : la sortie standard est séparée des journaux sur demande seulement,
// et complète une fois Caddy arrêté.
func TestStdout(t *testing.T) {
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Fatal("le binaire caddy est requis : lancer sh scripts/test.sh")
	}
	for _, split := range []bool{true, false} {
		socket, addr := filepath.Join(t.TempDir(), "admin.sock"), freeAddr(t)
		var cfg map[string]any
		json.Unmarshal(config(socket, addr, says("un")), &cfg)
		cfg["logging"] = map[string]any{"logs": map[string]any{"default": map[string]any{"writer": map[string]any{"output": "stdout"}}}}
		data, _ := json.Marshal(cfg)
		var out, errs strings.Builder
		e := New(bin, socket)
		e.Stderr = &errs
		if split {
			e.Stdout = &out
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		if err := e.Start(ctx, data); err != nil {
			t.Fatal(err)
		}
		e.Stop(ctx)
		cancel()
		const last = "shutdown complete"
		if strings.Contains(out.String(), last) != split || strings.Contains(errs.String(), last) == split {
			t.Errorf("séparées %v\nsortie : %s\nerreurs : %s", split, out.String(), errs.String())
		}
	}
}
