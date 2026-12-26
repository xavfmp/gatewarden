package tunnel

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Défauts trouvés par l'audit de sécurité de la 0.9.2.

// silent écoute sans jamais répondre ni fermer, même quand le visiteur est parti.
func silent(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	return l.Addr().String()
}

// open ouvre n connexions vers r.
func open(t *testing.T, socket string, n int) []net.Conn {
	var all []net.Conn
	for range n {
		c, err := net.Dial("unix", strings.TrimPrefix(socket, "unix/"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		all = append(all, c)
	}
	return all
}

// eventually attend que ok soit vrai.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 100 {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(what)
}

// TestRouteLimit : une cible saturée ne coupe pas les autres du même connecteur.
func TestRouteLimit(t *testing.T) {
	old := maxRouteTCP
	maxRouteTCP = 4
	t.Cleanup(func() { maxRouteTCP = old })
	if old*2 > maxAgentTCP || maxUDPSessions*2 > maxAgentUDP {
		t.Error("une seule route peut prendre plus de la moitié du connecteur")
	}
	b := newBench(t, 1, func(a *Agent) { a.maxTCP = 8 })
	r := Route{ConnectorID: 1, Network: "tcp", Target: silent(t)}
	m, err := b.g.Open([]Route{r})
	if err != nil {
		t.Fatal(err)
	}
	open(t, m[r], 20)
	eventually(t, "connexions non relayées", func() bool { return b.agent[1].tcp.Load() == 4 })
	if body, err := get(b.client(1, target(t, hello)), "/"); err != nil || body == "" {
		t.Error("autre site coupé :", body, err)
	}
}

// TestSilentTarget : une cible qui ignore le départ du visiteur rend sa place.
func TestSilentTarget(t *testing.T) {
	old := halfOpen
	halfOpen = 300 * time.Millisecond
	t.Cleanup(func() { halfOpen = old })
	b := newBench(t, 1)
	r := Route{ConnectorID: 1, Network: "tcp", Target: silent(t)}
	m, err := b.g.Open([]Route{r})
	if err != nil {
		t.Fatal(err)
	}
	all := open(t, m[r], 5)
	eventually(t, "connexions non relayées", func() bool { return b.agent[1].tcp.Load() == 5 })
	time.Sleep(3 * halfOpen)
	if n := b.agent[1].tcp.Load(); n != 5 {
		t.Error("connexion silencieuse mais entière coupée :", n)
	}
	for _, c := range all {
		c.Close()
	}
	eventually(t, "places jamais rendues", func() bool { return b.agent[1].tcp.Load() == 0 })
}

// TestHalfOpenAnswer : une réponse qui dure plus que halfOpen passe tant qu'elle avance.
func TestHalfOpenAnswer(t *testing.T) {
	old := halfOpen
	halfOpen = 300 * time.Millisecond
	t.Cleanup(func() { halfOpen = old })
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(io.Discard, c) // tout lire, puis répondre lentement
		for range 10 {
			c.Write([]byte("x"))
			time.Sleep(100 * time.Millisecond)
		}
	}()
	b := newBench(t, 1)
	r := Route{ConnectorID: 1, Network: "tcp", Target: l.Addr().String()}
	m, err := b.g.Open([]Route{r})
	if err != nil {
		t.Fatal(err)
	}
	c := open(t, m[r], 1)[0].(*net.UnixConn)
	c.Write([]byte("question"))
	c.CloseWrite()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if got, err := io.ReadAll(c); string(got) != "xxxxxxxxxx" {
		t.Errorf("%q %v", got, err)
	}
}
