// Streams TCP avec le module caddy-l4.
package phase0

import (
	"net"
	"testing"
	"time"
)

// layer4Config ajoute à la configuration de base un stream : :9443 vers le
// service d'écho TCP.
func layer4Config() map[string]any {
	cfg := baseConfig([]any{})
	cfg["apps"].(map[string]any)["layer4"] = map[string]any{"servers": map[string]any{"echo": map[string]any{
		"listen": []string{":9443"},
		"routes": []any{map[string]any{"handle": []any{map[string]any{
			"handler":   "proxy",
			"upstreams": []any{map[string]any{"dial": []string{"upstream:9000"}}},
		}}}},
	}}}
	return cfg
}

// TestLayer4TCP : un flux TCP brut est relayé dans les deux sens.
func TestLayer4TCP(t *testing.T) {
	mustLoad(t, layer4Config())
	conn, err := net.DialTimeout("tcp", "caddy:9443", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	echo(t, conn, "ping")
}
