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

// get lit la réponse d'une nouvelle connexion à addr.
func get(t *testing.T, addr string) string {
	t.Helper()
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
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
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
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
