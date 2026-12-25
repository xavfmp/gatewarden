package tunnel

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"gatewarden/internal/auth"
	"gatewarden/internal/connector"
)

// TestSlowLine : une ligne saturée, où tout attend des dizaines de secondes sans se
// perdre, n'est pas une ligne coupée.
func TestSlowLine(t *testing.T) {
	t.Parallel()
	b := newBench(t, 1)
	c := b.client(1, target(t, func(w http.ResponseWriter, _ *http.Request) {
		chunk := make([]byte, 64<<10)
		for {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	for range 8 {
		resp, err := c.Get("http://x/")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		go func() {
			if _, err := io.Copy(io.Discard, resp.Body); t.Context().Err() == nil {
				t.Error("téléchargement coupé :", err)
			}
		}()
	}
	b.wires[1].slow(100_000) // une fois les téléchargements lancés
	for end := time.Now().Add(40 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if !b.g.Status()[1].Connected || !b.agent[1].Connected() {
			t.Fatal("ligne lente prise pour une ligne coupée")
		}
	}
}

// slow limite à rate octets par seconde ce que le connecteur envoie. Rien ne se perd :
// tout attend, comme dans la file d'une carte réseau.
func (w *wire) slow(rate int) {
	queue := make(chan []byte, 1<<20)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.queue = queue
	go func() {
		due := time.Now()
		for p := range queue {
			due = due.Add(time.Duration(len(p)) * time.Second / time.Duration(rate))
			time.Sleep(time.Until(due))
			w.mu.Lock()
			w.back.Write(p)
			w.mu.Unlock()
		}
	}()
}

// names répond à toute question par ces adresses IPv4 ; sans adresse, par une erreur.
func names(t *testing.T, addresses ...[4]byte) *net.Resolver {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := server.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) != nil {
				continue
			}
			m.Response, m.Additionals = true, nil
			if len(addresses) == 0 {
				m.RCode = dnsmessage.RCodeServerFailure
			}
			for _, a := range addresses {
				if q := m.Questions[0]; q.Type == dnsmessage.TypeA {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}, Body: &dnsmessage.AResource{A: a}})
				}
			}
			out, _ := m.Pack()
			server.WriteTo(out, from)
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("udp", server.LocalAddr().String())
	}}
}

// TestSecondAddress : si la première adresse de Gatewarden est muette, le connecteur
// essaie la suivante.
func TestSecondAddress(t *testing.T) {
	t.Parallel()
	b := newBench(t, 0)
	b.add(1)
	if err := b.g.Apply(b.state); err != nil {
		t.Fatal(err)
	}
	tk := b.token[1]
	_, port, _ := net.SplitHostPort(tk.Endpoint)
	tk.Endpoint = "gatewarden.test:" + port
	b.token[1] = tk
	b.start(1, func(a *Agent) { a.Resolver = names(t, [4]byte{127, 0, 0, 2}, [4]byte{127, 0, 0, 1}) })
	b.wait(1, true, 25*time.Second)
}

// TestStoppedLink : une connexion qui aboutit pendant qu'on retire le connecteur est
// fermée : plus personne ne lui répondrait.
func TestStoppedLink(t *testing.T) {
	l := &link{cancel: func() {}}
	l.stop()
	here, there := net.Pipe()
	defer there.Close()
	l.conns.add(here)
	there.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := there.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("connexion restée ouverte :", err)
	}
}

// TestRestartIsNotDuplicate : relancer un connecteur, puis perdre un instant la ligne,
// ne fait pas croire à deux connecteurs ; une vraie alternance, si.
func TestRestartIsNotDuplicate(t *testing.T) {
	l := &link{connector: connector.Connector{ID: 1}, changed: make(chan struct{}), instances: map[string]time.Time{}}
	duplicate := func() bool { var s Status; l.status(&s); return s.Duplicate }
	for _, instance := range []string{"a", "b", "b"} {
		l.greet("1", instance)
		if duplicate() {
			t.Fatal("double emploi annoncé après une simple relance")
		}
	}
	l.greet("1", "a")
	if !duplicate() {
		t.Fatal("alternance non vue")
	}
}

// TestAgentLimits : des sessions UDP trop nombreuses ne prennent pas la place des sites,
// et chaque connexion compte pour une.
func TestAgentLimits(t *testing.T) {
	t.Parallel()
	b := newBench(t, 1, func(a *Agent) { a.maxTCP, a.maxUDP = 3, 2 })
	udp, tcp := Route{ConnectorID: 1, Network: "udp", Target: echoUDP(t)}, Route{ConnectorID: 1, Network: "tcp", Target: target(t, hello)}
	open := func(r Route, n int) (last net.Conn) {
		t.Helper()
		for range n {
			c, err := b.g.Dial(t.Context(), r)
			if err != nil {
				t.Fatal(r.Network, err)
			}
			t.Cleanup(func() { c.Close() })
			last = c
		}
		if err := test(b.g, r); codeOf(err) != CodeBusy {
			t.Fatal(r.Network, "au-delà de la limite :", err)
		}
		return last
	}
	open(udp, 2)
	open(tcp, 3).Close()
	for end := time.Now().Add(5 * time.Second); test(b.g, tcp) != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("place non rendue")
		}
	}
}

// TestNameServerFailure : un serveur de noms qui répond par une erreur, comme souvent
// derrière celui de Docker, désigne bien le nom comme fautif, et pas le réseau.
func TestNameServerFailure(t *testing.T) {
	a := &Agent{Resolver: names(t)}
	if _, code := a.dial(t.Context(), "tcp", "inconnue:80"); code != CodeUnknownName {
		t.Fatal(code)
	}
}

// TestInstanceName : tout nom qu'un connecteur peut tirer au sort est gardé tel quel.
// Refusé, il deviendrait vide, et deux connecteurs au même jeton passeraient pour un seul.
func TestInstanceName(t *testing.T) {
	for range 1000 {
		if name := auth.NewToken()[:16]; word(name) != name {
			t.Fatalf("%q devient %q", name, word(name))
		}
	}
}
