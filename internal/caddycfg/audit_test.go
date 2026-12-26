package caddycfg

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/host"
)

// Défauts trouvés par l'audit de sécurité de la 0.9.2.

// switching accepte tout changement de protocole et montre la suite, comme une cible
// tolérante ; sinon, elle décrit ce qu'elle reçoit.
func switching(w http.ResponseWriter, r *http.Request) {
	if up := r.Header.Get("Upgrade"); up != "" {
		c, rw, _ := w.(http.Hijacker).Hijack()
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: "+up+"\r\nConnection: Upgrade\r\n\r\n")
		line, _ := rw.ReadString('\n')
		io.WriteString(c, line)
		return
	}
	fmt.Fprintf(w, "user=%q cookie=%q real=%q forwarded=%q original=%q%q settings=%q", r.Header.Get("Remote-User"), r.Header.Get("Cookie"),
		r.Header.Get("X-Real-IP"), r.Header.Get("Forwarded"), r.Header.Get("X-Original-URL"), r.Header.Get("X-Rewrite-URL"), r.Header.Get("HTTP2-Settings"))
}

// TestOnlyWebSocketUpgrades : par un chemin ouvert, aucun autre protocole n'ouvre un tunnel
// qui échapperait à l'accès.
func TestOnlyWebSocketUpgrades(t *testing.T) {
	b := newAccessBench(t, switching)
	for protocol, want := range map[string]int{"websocket": 101, "WebSocket": 101, "h2c": 200, "nimporte": 200, "websocket, h2c": 200} {
		c, err := net.Dial("tcp", b.site.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "GET /api/ HTTP/1.1\r\nHost: a.fr\r\nConnection: Upgrade\r\nUpgrade: %s\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", protocol)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode != want {
			t.Errorf("%s : %v %v, attendu %d", protocol, resp, err, want)
			continue
		}
		if want == 200 {
			if body, _ := io.ReadAll(resp.Body); !strings.Contains(string(body), `settings=""`) {
				t.Errorf("%s : %s", protocol, body)
			}
		}
	}
}

// TestIdentityStays : un membre ne peut pas faire disparaître son nom.
func TestIdentityStays(t *testing.T) {
	b := newAccessBench(t, switching)
	v := b.signIn()
	v.get("a.fr", "/") // ouvre la session du site
	resp, body := v.do(v.request("GET", "a.fr", "/", nil, "Connection", "Remote-User, Remote-Name"))
	if resp.StatusCode != 200 || !strings.Contains(body, `user="alice"`) {
		t.Error(resp.StatusCode, body)
	}
}

// TestPublicSiteHidesPortalCookie : un site public qui a repris l'ancien nom du portail ne
// reçoit pas la session de ses membres. Les autres cookies passent.
func TestPublicSiteHidesPortalCookie(t *testing.T) {
	b := newAccessBench(t, switching)
	v := &visitor{b, map[string]map[string]string{"nu.fr": {"__Host-gw_portal": "secret", "panier": "3"}}}
	_, body := v.do(v.request("GET", "nu.fr", "/", nil))
	if strings.Contains(body, "secret") || !strings.Contains(body, "panier=3") {
		t.Error(body)
	}
}

// TestMisleadingHeaders : la cible reçoit la vraie adresse, et aucun autre chemin que celui
// qui a été jugé.
func TestMisleadingHeaders(t *testing.T) {
	b := newAccessBench(t, switching)
	v := &visitor{b, map[string]map[string]string{}}
	_, body := v.do(v.request("GET", "nu.fr", "/", nil, "X-Real-IP", "6.6.6.6", "Forwarded", "for=6.6.6.6", "X-Original-URL", "/admin", "X-Rewrite-URL", "/admin"))
	if !strings.Contains(body, `real="127.0.0.1" forwarded="" original=""""`) {
		t.Error(body)
	}
}

// TestDiskReserve : quand la réserve est atteinte, les envois de fichiers sont refusés, même
// en observation ; le reste passe.
func TestDiskReserve(t *testing.T) {
	old := diskReserve
	t.Cleanup(func() { diskReserve = old })
	form := "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\r\nabc\r\n--x--\r\n"
	for _, c := range []struct {
		reserve uint64
		want    int
	}{{0, 200}, {1 << 60, 507}} {
		diskReserve = c.reserve
		s := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }),
			h(1, "bloque.fr", protected(host.WAFBlock)), h(2, "observe.fr", protected(host.WAFObserve)))
		for _, name := range []string{"bloque.fr", "observe.fr"} {
			if code, body := s.ask(name, "POST", "/", "multipart/form-data; boundary=x", form); code != c.want {
				t.Errorf("%s, réserve %d : %d %s", name, c.reserve, code, body)
			}
			if code, body := s.ask(name, "POST", "/", "application/json", `{"a":1}`); code != 200 {
				t.Errorf("%s, JSON : %d %s", name, code, body)
			}
		}
		s.stop()
	}
	if data, _ := json.Marshal(diskGuard()); old != 1<<30 || !strings.Contains(string(data), "gatewarden_disk") {
		t.Error(old, string(data))
	}
}
