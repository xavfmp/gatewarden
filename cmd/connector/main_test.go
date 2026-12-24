package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"gatewarden/internal/connector"
)

// TestDispatch : réglages manquants ou fautifs dits clairement, sans répéter le jeton.
func TestDispatch(t *testing.T) {
	token := connector.Token{Endpoint: "a.fr:51820", Server: connector.NewPrivateKey().Public(), Private: connector.NewPrivateKey(), Shared: connector.NewSharedKey(),
		Address: netip.MustParseAddr("198.18.77.2")}
	text := token.Encode()
	file := filepath.Join(t.TempDir(), "jeton")
	if err := os.WriteFile(file, []byte(text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		env  map[string]string
		want string
	}{
		{nil, nil, "GATEWARDEN_TOKEN manque"},
		{nil, map[string]string{"GATEWARDEN_TOKEN": text[:50]}, "mal copié"},
		{nil, map[string]string{"GATEWARDEN_TOKEN": text, "GATEWARDEN_TOKEN_FILE": file}, "un seul"},
		{nil, map[string]string{"GATEWARDEN_TOKEN_FILE": file + "x"}, "GATEWARDEN_TOKEN_FILE"},
		{nil, map[string]string{"GATEWARDEN_TOKEN": text, "GATEWARDEN_ALLOW": "jellyfin"}, "GATEWARDEN_ALLOW"},
		{[]string{"x"}, nil, "commande inconnue"},
		{[]string{"health"}, map[string]string{"GATEWARDEN_TOKEN_FILE": file}, "ne tourne pas"},
	} {
		var out strings.Builder
		err := dispatch(t.Context(), c.args, func(k string) string { return c.env[k] }, &out)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), text[:50]) {
			t.Errorf("%v %v : %v", c.args, c.want, err)
		}
	}
	var out strings.Builder
	if err := dispatch(t.Context(), []string{"version"}, os.Getenv, &out); err != nil || out.String() == "" {
		t.Error(err)
	}
	var connected atomic.Bool
	if err := serveHealth(t.Context(), token, connected.Load); err != nil {
		t.Fatal(err)
	}
	if health(token) == nil {
		t.Error("sain sans être connecté")
	}
	connected.Store(true)
	if err := health(token); err != nil {
		t.Error(err)
	}
	if serveHealth(t.Context(), token, connected.Load) == nil {
		t.Error("deux connecteurs au même jeton dans le même réseau")
	}
}
