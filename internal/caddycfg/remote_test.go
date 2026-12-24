package caddycfg

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/connector"
	"gatewarden/internal/host"
	"gatewarden/internal/stream"
	"gatewarden/internal/tunnel"
)

// through fait passer un site par le connecteur 1.
func through(p *host.Host) { id := int64(1); p.ConnectorID = &id }

// TestConnectorConfig : socket du relais, nom annoncé en HTTPS, streams ; un site
// désactivé n'a besoin de rien ; un chemin manquant est une erreur.
func TestConnectorConfig(t *testing.T) {
	id := int64(1)
	hosts := []host.Host{h(1, "a.fr", through, func(p *host.Host) { p.TargetHost, p.TargetPort, p.Scheme = "nas", 5001, "https" }), h(2, "b.fr"),
		h(3, "c.fr", through, func(p *host.Host) { p.TargetHost, p.Enabled = "absent", false })}
	streams := []stream.Stream{{ID: 1, Protocol: "udp", ListenPort: 5, TargetHost: "jeu", TargetPort: 6, Enabled: true, ConnectorID: &id}}
	o := Options{Remote: map[connector.Route]string{{ConnectorID: 1, Network: "tcp", Target: "nas:5001"}: "unix//s/x.sock", {ConnectorID: 1, Network: "udp", Target: "jeu:6"}: "udp/127.0.0.1:7"}}
	s := built(t, o, hosts, https...)
	has(t, s, `"dial":"unix//s/x.sock"`, `"server_name":"nas"`, `"Host":["{http.request.hostport}"]`)
	data, err := Build(hosts, streams, o)
	// Deux fois : le site est servi en HTTP et en HTTPS. Pas une de plus pour b.fr.
	if err != nil || !strings.Contains(string(data), `"dial":["udp/127.0.0.1:7"]`) || strings.Count(string(data), "server_name") != 2 {
		t.Fatal(err, string(data))
	}
	if _, err := Build(hosts, streams, Options{}); err == nil || !strings.Contains(err.Error(), "nas:5001") {
		t.Fatal(err)
	}
}

// remoteBench lance un site direct et un site distant, vers la même cible, avec un
// vrai Caddy et un vrai tunnel.
func remoteBench(t *testing.T, target http.HandlerFunc) site {
	upstream := httptest.NewServer(target)
	t.Cleanup(upstream.Close)
	port := upstream.Listener.Addr().(*net.TCPAddr).Port
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	g, err := tunnel.NewGateway(udp, t.TempDir()+"/s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	key, private, shared := connector.NewPrivateKey(), connector.NewPrivateKey(), connector.NewSharedKey()
	address, _ := connector.FreeAddress(nil)
	hosts := []host.Host{h(1, "direct.fr", func(p *host.Host) { p.TargetPort = port }), h(2, "distant.fr", through, func(p *host.Host) { p.TargetPort = port })}
	hosts[1].TargetHost = "127.0.0.1"
	routes := connector.Routes(hosts, nil)
	remote, err := g.Open(routes)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Apply(tunnel.State{Key: key, Routes: routes, Connectors: []connector.Connector{{ID: 1, Enabled: true, Address: address, Public: private.Public(), Shared: shared}}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go (&tunnel.Agent{Token: connector.Token{Endpoint: fmt.Sprintf("127.0.0.1:%d", udp), Server: key.Public(), Private: private, Shared: shared, Address: address}, Logf: t.Logf}).Run(ctx)
	for end := time.Now().Add(10 * time.Second); !g.Status()[1].Connected; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("connecteur non connecté")
		}
	}
	return serveWith(t, Options{Remote: remote}, io.Discard, target, hosts...)
}

// TestRemoteSite : un site distant se comporte comme un autre ; la cible connaît
// l'adresse du visiteur et le nom demandé.
func TestRemoteSite(t *testing.T) {
	s := remoteBench(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s %s", r.Method, r.Host, r.Header.Get("X-Forwarded-For"), body)
	})
	if code, body := s.ask("distant.fr", "POST", "/x", "text/plain", "bonjour"); code != 200 || body != "POST distant.fr 127.0.0.1 bonjour" {
		t.Fatal(code, body)
	}
}

// TestRemoteThroughput mesure le coût d'un connecteur, avec BENCH=1 seulement.
func TestRemoteThroughput(t *testing.T) {
	if os.Getenv("BENCH") == "" {
		t.Skip("mesure : BENCH=1")
	}
	s := remoteBench(t, func(http.ResponseWriter, *http.Request) {})
	for _, name := range []string{"direct.fr", "distant.fr", "direct.fr", "distant.fr"} {
		hammer(t, name, func() *http.Request {
			req, _ := http.NewRequest("GET", "http://"+s.addr+"/", nil)
			req.Host = name
			return req
		})
	}
}
