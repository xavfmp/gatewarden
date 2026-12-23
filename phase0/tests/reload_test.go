// Chargement à chaud : un changement de configuration ne doit ni couper les
// échanges en cours ni casser le service si la nouvelle configuration est fausse.
package phase0

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// changedConfig renvoie une configuration différente de celle servie (route en
// plus) : Caddy ignore un chargement identique.
func changedConfig(route map[string]any) map[string]any {
	return baseConfig([]any{route, proxyRoute("protected.test")})
}

// delayedRoute relaie site.test en gardant les connexions basculées (WebSocket)
// ouvertes pendant delay après un rechargement.
func delayedRoute(delay string) map[string]any {
	route := proxyRoute("site.test")
	if delay != "" {
		handlers := route["handle"].([]any)
		handlers[len(handlers)-1].(map[string]any)["stream_close_delay"] = delay
	}
	return route
}

// TestReloadKeepsSlowResponse : une réponse en cours arrive en entier malgré un
// rechargement.
func TestReloadKeepsSlowResponse(t *testing.T) {
	mustLoad(t, baseConfig([]any{proxyRoute("site.test")}))
	c := newClient(t, false, nil)
	getEventually(t, c, "https://site.test/")
	c.Timeout = 30 * time.Second
	resp, err := c.Get("https://site.test/slow")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	time.Sleep(time.Second)
	mustLoad(t, changedConfig(proxyRoute("site.test")))
	body, err := io.ReadAll(resp.Body)
	if n := strings.Count(string(body), "morceau"); err != nil || n != 10 {
		t.Fatalf("%d morceaux sur 10, erreur %v", n, err)
	}
}

// TestReloadKeepsWebSocket : avec stream_close_delay, une WebSocket ouverte
// répond encore 5 s après un rechargement.
func TestReloadKeepsWebSocket(t *testing.T) {
	mustLoad(t, baseConfig([]any{delayedRoute("30s")}))
	getEventually(t, newClient(t, false, nil), "https://site.test/")
	ws := openWebSocket(t)
	echo(t, ws, "avant")
	mustLoad(t, changedConfig(delayedRoute("30s")))
	time.Sleep(5 * time.Second)
	echo(t, ws, "après")
}

// TestReloadWebSocketLifetime : après un rechargement, une WebSocket est coupée
// tout de suite sans stream_close_delay, et au bout du délai avec. Elle n'est pas
// conservée au-delà.
func TestReloadWebSocketLifetime(t *testing.T) {
	cases := []struct {
		delay    string
		min, max time.Duration
	}{
		{"", 0, 5 * time.Second},
		{"30s", 29 * time.Second, 40 * time.Second},
	}
	for _, c := range cases {
		mustLoad(t, baseConfig([]any{delayedRoute(c.delay)}))
		getEventually(t, newClient(t, false, nil), "https://site.test/")
		ws := openWebSocket(t)
		echo(t, ws, "avant")
		closed := make(chan struct{})
		go func() {
			io.Copy(io.Discard, ws)
			close(closed)
		}()
		start := time.Now()
		mustLoad(t, changedConfig(delayedRoute(c.delay)))
		select {
		case <-closed:
			lived := time.Since(start)
			t.Logf("stream_close_delay=%q : coupée %v après le rechargement", c.delay, lived.Round(100*time.Millisecond))
			if lived < c.min || lived > c.max {
				t.Errorf("stream_close_delay=%q : durée %v hors de [%v, %v]", c.delay, lived, c.min, c.max)
			}
		case <-time.After(c.max):
			t.Errorf("stream_close_delay=%q : toujours ouverte après %v", c.delay, c.max)
		}
	}
}

// TestInvalidConfigRejected : une configuration fausse est refusée et
// l'ancienne continue de servir.
func TestInvalidConfigRejected(t *testing.T) {
	mustLoad(t, baseConfig([]any{proxyRoute("site.test")}))
	c := newClient(t, false, nil)
	getEventually(t, c, "https://site.test/")
	bad := baseConfig([]any{proxyRoute("site.test", map[string]any{"handler": "nexistepas"})})
	if code, body := loadConfig(t, bad); code != http.StatusBadRequest {
		t.Fatalf("statut %d : %s", code, body)
	}
	resp, body := getEventually(t, c, "https://site.test/")
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("après refus : %d %q", resp.StatusCode, body)
	}
}
