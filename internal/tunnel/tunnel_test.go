package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"gatewarden/internal/connector"
)

// wire est la ligne entre un connecteur et Gatewarden : elle se coupe, et change
// l'adresse d'où semble appeler le connecteur.
type wire struct {
	address string // à donner au connecteur
	cut     atomic.Bool
	front   net.PacketConn

	mu    sync.Mutex
	back  net.Conn // vers Gatewarden
	from  net.Addr
	queue chan []byte // vers Gatewarden, quand la ligne est lente
}

// newWire tend une ligne vers le port de Gatewarden.
func newWire(t *testing.T, port int) *wire {
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &wire{address: front.LocalAddr().String(), front: front}
	w.move(t, port)
	t.Cleanup(func() { front.Close(); w.back.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := front.ReadFrom(b)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			w.mu.Lock()
			w.from = from
			if !w.cut.Load() && err == nil {
				if w.queue != nil {
					w.queue <- bytes.Clone(b[:n])
				} else {
					w.back.Write(b[:n])
				}
			}
			w.mu.Unlock()
		}
	}()
	return w
}

// move fait appeler le connecteur depuis un autre port.
func (w *wire) move(t *testing.T, port int) {
	back, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	if w.back != nil {
		w.back.Close()
	}
	w.back = back
	w.mu.Unlock()
	go func() {
		b := make([]byte, 65535)
		for {
			n, err := back.Read(b)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			w.mu.Lock()
			from := w.from
			w.mu.Unlock()
			if err == nil && from != nil && !w.cut.Load() {
				w.front.WriteTo(b[:n], from)
			}
		}
	}()
}

// bench est un Gatewarden et ses connecteurs, dans le même processus.
type bench struct {
	t     *testing.T
	g     *Gateway
	dir   string
	state State
	wires map[int64]*wire
	agent map[int64]*Agent
	token map[int64]connector.Token
	stop  map[int64]func()
}

// freePort renvoie un port UDP libre.
func freePort(t *testing.T) int {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// newBench lance n connecteurs, et attend qu'ils soient tous connectés.
func newBench(t *testing.T, n int, options ...func(*Agent)) *bench {
	t.Helper()
	b := &bench{t: t, dir: t.TempDir() + "/s", state: State{Key: connector.NewPrivateKey()},
		wires: map[int64]*wire{}, agent: map[int64]*Agent{}, token: map[int64]connector.Token{}, stop: map[int64]func(){}}
	var err error
	if b.g, err = NewGateway(freePort(t), b.dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.g.Close() })
	for id := int64(1); id <= int64(n); id++ {
		b.add(id)
	}
	if err := b.g.Apply(b.state); err != nil {
		t.Fatal(err)
	}
	for id := int64(1); id <= int64(n); id++ {
		b.start(id, options...)
	}
	for id := int64(1); id <= int64(n); id++ {
		b.wait(id, true, 10*time.Second)
	}
	return b
}

// add ajoute le connecteur id à l'état voulu.
func (b *bench) add(id int64) {
	private, shared := connector.NewPrivateKey(), connector.NewSharedKey()
	address := netip.AddrFrom4([4]byte{198, 18, 77, byte(id + 1)})
	b.wires[id] = newWire(b.t, b.g.Port())
	b.token[id] = connector.Token{Endpoint: b.wires[id].address, Server: b.state.Key.Public(), Private: private, Shared: shared, Address: address}
	b.state.Connectors = append(b.state.Connectors, connector.Connector{ID: id, Enabled: true, Address: address, Public: private.Public(), Shared: shared})
}

// start lance le connecteur id.
func (b *bench) start(id int64, options ...func(*Agent)) {
	a := &Agent{Token: b.token[id], Version: "1.2.3", Logf: b.t.Logf}
	for _, o := range options {
		o(a)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := a.Run(ctx); err != nil {
			b.t.Error(err)
		}
	}()
	stop := sync.OnceFunc(func() { cancel(); <-done })
	b.agent[id], b.stop[id] = a, stop
	b.t.Cleanup(stop)
}

// wait attend que le connecteur id soit connecté, ou non.
func (b *bench) wait(id int64, up bool, limit time.Duration) {
	b.t.Helper()
	for end := time.Now().Add(limit); b.g.Status()[id].Connected != up; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			b.t.Fatalf("connecteur %d, connecté : %t après %v", id, !up, limit)
		}
	}
}

// client renvoie un client HTTP qui passe par le connecteur id vers target, comme Caddy.
func (b *bench) client(id int64, target string) *http.Client {
	b.t.Helper()
	r := Route{ConnectorID: id, Network: "tcp", Target: target}
	dials, err := b.g.Open([]Route{r})
	if err != nil {
		b.t.Fatal(err)
	}
	path, ok := strings.CutPrefix(dials[r], "unix/")
	if !ok {
		b.t.Fatal(dials[r])
	}
	transport := &http.Transport{MaxIdleConnsPerHost: 64, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", path)
	}}
	b.t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

// get renvoie le corps de http://x+path.
func get(c *http.Client, path string) (string, error) {
	resp, err := c.Get("http://x" + path)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

// target est un serveur HTTP « distant ».
func target(t *testing.T, h http.HandlerFunc) string {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://")
}

// hello répond toujours la même chose.
func hello(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "bonjour") }

// closedPort renvoie une adresse où rien n'écoute.
func closedPort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// codeOf renvoie le code d'une *TargetError, "" sans erreur.
func codeOf(err error) string {
	var target *TargetError
	if errors.As(err, &target) {
		return target.Code
	}
	return fmt.Sprint(err)
}

// test joint r, puis raccroche.
func test(g *Gateway, r Route) error {
	c, err := g.Dial(context.Background(), r)
	if err == nil {
		c.Close()
	}
	return err
}

// TestTunnel : requêtes et envois servis, états, raison de chaque échec, corps relayé
// intact dans les deux sens.
func TestTunnel(t *testing.T) {
	t.Parallel()
	b := newBench(t, 1)
	address := target(t, func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) })
	sent := bytes.Repeat([]byte("0123456789abcdef"), 1<<18) // 4 Mio
	resp, err := b.client(1, address).Post("http://x/", "x", bytes.NewReader(sent))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(resp.Body); err != nil || !bytes.Equal(got, sent) {
		t.Fatal(len(got), err)
	}
	s := b.g.Status()[1]
	if !s.Connected || s.Version != "1.2.3" || s.Address != "127.0.0.1" || s.LastSeen == 0 || s.Duplicate || s.Received < 1<<22 || s.Sent < 1<<22 || !b.agent[1].Connected() {
		t.Errorf("%+v", s)
	}
	for target, code := range map[string]string{address: "", closedPort(t): CodeRefused, "nom-absent.invalid:80": CodeUnknownName, "sans-port": CodeProtocol, "a:99999": CodeProtocol, "a:80\n{}": CodeProtocol} {
		if got := codeOf(test(b.g, Route{ConnectorID: 1, Network: "tcp", Target: target})); got != code && !(code == "" && got == "<nil>") {
			t.Errorf("%q : %q, attendu %q", target, got, code)
		}
	}
	if got := codeOf(test(b.g, Route{ConnectorID: 2, Network: "tcp", Target: address})); got != CodeOffline {
		t.Error(got)
	}
	// Une demande plus longue que permis ne bloque rien.
	if got := codeOf(test(b.g, Route{ConnectorID: 1, Network: "tcp", Target: strings.Repeat("a", 9000) + ":80"})); got != CodeProtocol && got != CodeOffline {
		t.Error(got)
	}
}

// TestWrongKeys : clé partagée fausse, connecteur inconnu ou désactivé : aucune réponse.
func TestWrongKeys(t *testing.T) {
	t.Parallel()
	b := newBench(t, 0)
	b.add(1)
	b.add(2)
	b.add(3)
	wrong := b.token[1]
	wrong.Shared = connector.NewSharedKey()
	b.token[1] = wrong
	b.state.Connectors[1].Enabled = false
	b.state.Connectors = b.state.Connectors[:2]
	if err := b.g.Apply(b.state); err != nil {
		t.Fatal(err)
	}
	for id := int64(1); id <= 3; id++ {
		b.start(id)
	}
	time.Sleep(4 * time.Second)
	if s := b.g.Status(); len(s) != 1 || s[1].Connected || s[1].LastSeen != 0 {
		t.Errorf("%+v", s)
	}
	for id, a := range b.agent {
		if a.Connected() {
			t.Error("connecté :", id)
		}
	}
}

// TestIsolation : un connecteur hostile n'atteint rien chez Gatewarden ni chez un autre
// connecteur, même en se faisant passer pour lui.
func TestIsolation(t *testing.T) {
	t.Parallel()
	b := newBench(t, 2)
	admin := target(t, hello)
	_, adminPort, _ := net.SplitHostPort(admin)
	n, _ := strconv.Atoi(adminPort)
	b.stop[1]()
	for _, from := range []netip.Addr{b.token[1].Address, b.token[2].Address} {
		tun, network, err := netstack.CreateNetTUN([]netip.Addr{from}, nil, mtu)
		if err != nil {
			t.Fatal(err)
		}
		dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		defer dev.Close()
		tk := b.token[1]
		if err := errors.Join(dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\npreshared_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=1\n",
			tk.Private.Hex(), tk.Server.Hex(), tk.Shared.Hex(), tk.Endpoint)), dev.Up()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond)
		var wg sync.WaitGroup
		for _, to := range []netip.Addr{connector.GatewayAddress, b.token[2].Address, netip.MustParseAddr("127.0.0.1")} {
			for _, port := range []int{1, 80, 81, 443, 2019, b.g.Port(), n} {
				wg.Go(func() {
					ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
					defer cancel()
					if c, err := network.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(to, uint16(port))); err == nil {
						c.Close()
						t.Errorf("%s joint %s:%d", from, to, port)
					}
				})
			}
		}
		wg.Wait()
		dev.Close()
	}
	// L'autre connecteur, lui, n'a rien remarqué.
	if body, err := get(b.client(2, admin), "/"); body != "bonjour" {
		t.Error(body, err)
	}
}

// TestCut : la ligne se coupe sans prévenir ; tout ce qui attendait finit, puis revient.
func TestCut(t *testing.T) {
	t.Parallel()
	b := newBench(t, 1)
	stall := make(chan struct{})
	c := b.client(1, target(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/attente" {
			<-stall
		}
		hello(w, r)
	}))
	defer close(stall)
	var warm sync.WaitGroup
	for range 32 { // des connexions prêtes à resservir
		warm.Go(func() { get(c, "/") })
	}
	warm.Wait()
	b.wires[1].cut.Store(true)
	start := time.Now()
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			path := "/"
			if i%2 == 0 {
				path = "/attente"
			}
			if _, err := get(c, path); err == nil {
				t.Error("réponse à travers une ligne coupée")
			}
			if d := time.Since(start); d > 25*time.Second {
				t.Errorf("première erreur après %v", d)
			}
		})
	}
	b.wait(1, false, 18*time.Second)
	wg.Wait()
	again := time.Now()
	get(c, "/")
	if d := time.Since(again); d > 6*time.Second {
		t.Errorf("erreur suivante après %v", d)
	}
	b.wires[1].cut.Store(false)
	b.wait(1, true, 35*time.Second)
	if body, err := get(c, "/"); body != "bonjour" {
		t.Fatal(body, err)
	}
	// Le connecteur appelle d'ailleurs : rien ne se perd.
	b.wires[1].move(t, b.g.Port())
	if body, err := get(c, "/"); body != "bonjour" {
		t.Fatal(body, err)
	}
}

// TestPaused : un visiteur qui met un téléchargement en pause n'est pas coupé.
func TestPaused(t *testing.T) {
	t.Parallel()
	b := newBench(t, 1)
	const size = 64 << 20
	c := b.client(1, target(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.Write(make([]byte, size))
	}))
	resp, err := c.Get("http://x/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	io.CopyN(io.Discard, resp.Body, 1<<20)
	time.Sleep(35 * time.Second)
	if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != size-1<<20 {
		t.Fatal(n, err)
	}
}

// TestGatewayRestart : Gatewarden redémarre sur le même port ; le connecteur revient seul.
func TestGatewayRestart(t *testing.T) {
	t.Parallel()
	b := newBench(t, 1)
	port := b.g.Port()
	b.g.Close()
	time.Sleep(time.Second)
	g, err := NewGateway(port, b.dir)
	if err != nil {
		t.Fatal(err)
	}
	b.g = g
	if err := g.Apply(b.state); err != nil {
		t.Fatal(err)
	}
	b.wait(1, true, 25*time.Second)
	if body, err := get(b.client(1, target(t, hello)), "/"); body != "bonjour" {
		t.Fatal(body, err)
	}
}

// TestPortTaken : un port déjà pris se dit, et se répare au changement suivant.
func TestPortTaken(t *testing.T) {
	t.Parallel()
	taken, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewGateway(taken.LocalAddr().(*net.UDPAddr).Port, t.TempDir()+"/s")
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	s := State{Key: connector.NewPrivateKey()}
	if err := g.Apply(s); err != nil || g.dev != nil {
		t.Fatal("port ouvert sans connecteur :", err)
	}
	k := connector.NewPrivateKey()
	s.Connectors = []connector.Connector{{ID: 1, Enabled: true, Address: netip.MustParseAddr("198.18.77.2"), Public: k.Public()}}
	s.Routes = []Route{{ConnectorID: 1, Network: "tcp", Target: "a:1"}}
	if _, err := g.Open(s.Routes); err != nil {
		t.Fatal(err)
	}
	if err := g.Apply(s); err == nil || g.Err() == nil {
		t.Fatal("port déjà pris ignoré")
	}
	taken.Close()
	if err := g.Apply(s); err != nil || g.Err() != nil || len(g.Status()) != 1 {
		t.Fatal(err, g.Err(), g.Status())
	}
}

// TestDuplicate : deux connecteurs au même jeton se prennent la place ; on le voit.
func TestDuplicate(t *testing.T) {
	t.Parallel()
	b := newBench(t, 1)
	b.token[1] = func() connector.Token {
		tk := b.token[1]
		tk.Endpoint = newWire(t, b.g.Port()).address
		return tk
	}()
	b.start(1)
	// Il faut voir revenir le premier après le second : vingt secondes d'ordinaire, mais
	// plusieurs tours, donc plus d'une minute parfois, sur une machine lente.
	for end := time.Now().Add(3 * time.Minute); !b.g.Status()[1].Duplicate; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%+v", b.g.Status()[1])
		}
	}
}

// echoUDP renvoie chaque paquet, précédé de l'adresse d'où il vient.
func echoUDP(t *testing.T) string {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, maxDatagram)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			c.WriteTo(append([]byte(from.String()+" "), b[:n]...), from)
		}
	}()
	return c.LocalAddr().String()
}

// TestRelayUDP : une session par visiteur, de grands paquets, le silence et le nombre
// bornés, la perte du connecteur.
func TestRelayUDP(t *testing.T) {
	t.Parallel()
	b := newBench(t, 1)
	r, err := b.g.listenUDP(Route{ConnectorID: 1, Network: "udp", Target: echoUDP(t)}, 700*time.Millisecond, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	visitor := func() net.Conn {
		c, err := net.Dial("udp", strings.TrimPrefix(r.address, "udp/"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	// ask envoie text et renvoie le port vu par la cible : il nomme la session.
	ask := func(c net.Conn, text string) string {
		t.Helper()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		c.Write([]byte(text))
		buffer := make([]byte, maxDatagram)
		n, err := c.Read(buffer)
		from, got, _ := strings.Cut(string(buffer[:n]), " ")
		if err != nil || got != text {
			t.Fatal(len(got), err)
		}
		return from
	}
	a, c := visitor(), visitor()
	first := ask(a, "un")
	if again, other := ask(a, strings.Repeat("x", 9000)), ask(c, "deux"); again != first || other == first {
		t.Error(first, again, other)
	}
	time.Sleep(1200 * time.Millisecond) // silence
	if second := ask(a, "trois"); second == first {
		t.Error("session gardée malgré le silence")
	}
	kept := ask(a, "encore")
	ask(visitor(), "b")
	ask(visitor(), "c")
	ask(visitor(), "d") // quatrième : a, la plus ancienne, cède sa place
	if now := ask(a, "retour"); now == kept {
		t.Error("nombre de sessions non borné")
	}
	// Cible absente : les paquets se perdent, rien ne se bloque.
	none, err := b.g.listenUDP(Route{ConnectorID: 1, Network: "udp", Target: closedPort(t)}, time.Second, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer none.close()
	lost, _ := net.Dial("udp", strings.TrimPrefix(none.address, "udp/"))
	defer lost.Close()
	for range 200 {
		lost.Write([]byte("x"))
	}
	ask(a, "toujours là")
}

// TestApply : modifier des connecteurs et des cibles n'interrompt pas les autres, et ne
// laisse rien derrière.
func TestApply(t *testing.T) {
	b := newBench(t, 2)
	begin := make(chan struct{})
	const size = 300 << 20
	c := b.client(1, target(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(size))
		for i := range size >> 20 {
			w.Write(make([]byte, 1<<20))
			if i == 4 {
				close(begin)
			}
		}
	}))
	done := make(chan error, 1)
	go func() {
		resp, err := c.Get("http://x/")
		if err == nil {
			var n int64
			if n, err = io.Copy(io.Discard, resp.Body); err == nil && n != size {
				err = fmt.Errorf("%d octets", n)
			}
		}
		done <- err
	}()
	<-begin
	other := target(t, hello)
	before := runtime.NumGoroutine()
	for i := range 200 {
		s := b.state
		s.Routes = []Route{{ConnectorID: 2, Network: "tcp", Target: other}, {ConnectorID: 2, Network: "udp", Target: other},
			{ConnectorID: 2, Network: "tcp", Target: "autre:" + strconv.Itoa(i+1)}}
		if _, err := b.g.Open(s.Routes); err != nil {
			t.Fatal(err)
		}
		switch i % 3 {
		case 1:
			s.Connectors = s.Connectors[:1]
		case 2:
			changed := s.Connectors[1]
			changed.Shared = connector.NewSharedKey()
			s.Connectors = []connector.Connector{s.Connectors[0], changed}
		}
		if err := b.g.Apply(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		t.Error("téléchargement interrompu :", err)
	}
	if err := b.g.Apply(b.state); err != nil {
		t.Fatal(err)
	}
	if len(b.g.relays) != 0 {
		t.Error(len(b.g.relays), "portes restées ouvertes")
	}
	b.wait(2, true, 35*time.Second)
	if body, err := get(b.client(2, other), "/"); body != "bonjour" {
		t.Error(body, err)
	}
	for end := time.Now().Add(10 * time.Second); runtime.NumGoroutine() > before+20; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d goroutines, %d avant", runtime.NumGoroutine(), before)
		}
	}
}

// TestAllow : la limite posée chez le connecteur.
func TestAllow(t *testing.T) {
	allow, err := ParseAllow(" Jellyfin:8096, 192.168.1.10:*,10.0.0.0/8:80,[fd00::1]:443, *.x:1 ")
	if err == nil {
		t.Fatal("joker accepté : il laisserait croire qu'il est compris", allow)
	}
	allow, err = ParseAllow(" Jellyfin:8096, 192.168.1.10:*,10.0.0.7/8:80,[fd00::1]:443")
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]bool{"jellyfin:8096": true, "JELLYFIN.:8096": true, "jellyfin:80": false, "autre:8096": false,
		"192.168.1.10:22": true, "192.168.1.11:22": false, "10.200.0.1:80": true, "10.200.0.1:81": false, "::ffff:10.1.1.1:80": true, "fd00::1:443": true, "fd00::2:443": false} {
		i := strings.LastIndexByte(in, ':')
		port, _ := strconv.Atoi(in[i+1:])
		got := allow.named(in[:i], port)
		if ip, err := netip.ParseAddr(in[:i]); err == nil {
			got = got || allow.address(ip, port)
		}
		if got != want {
			t.Errorf("%s : %t", in, got)
		}
	}
	for _, bad := range []string{"jellyfin", "a:0", "a:x", ":80", "a:80,", ",", "192.168.1:80", "fd00::1:443", "http://a:80", "a b:80", "10.0.0.0/33:80"} {
		if a, err := ParseAllow(bad); err == nil {
			t.Errorf("%q accepté : %v", bad, a)
		}
	}
	if a, err := ParseAllow(" "); a != nil || err != nil || !a.named("x", 1) || !a.address(netip.MustParseAddr("1.1.1.1"), 1) {
		t.Error("vide : tout est permis", a, err)
	}
	t.Run("à travers le tunnel", func(t *testing.T) {
		t.Parallel()
		ok, other := target(t, hello), target(t, hello)
		_, port, _ := net.SplitHostPort(other)
		allow, err := ParseAllow(ok + ",exemple:" + port)
		if err != nil {
			t.Fatal(err)
		}
		b := newBench(t, 1, func(a *Agent) { a.Allow = allow })
		// localhost mène à une adresse permise, sur un autre port.
		for target, code := range map[string]string{ok: "<nil>", other: CodeNotAllowed, "localhost:" + port: CodeNotAllowed, "exemple:" + port: CodeUnknownName} {
			if got := codeOf(test(b.g, Route{ConnectorID: 1, Network: "tcp", Target: target})); got != code {
				t.Errorf("%s : %s, attendu %s", target, got, code)
			}
			if got := codeOf(test(b.g, Route{ConnectorID: 1, Network: "udp", Target: target})); got != code {
				t.Errorf("%s en UDP : %s, attendu %s", target, got, code)
			}
		}
	})
}

// FuzzProtocol : ce que répond un connecteur ne provoque ni panique, ni code ou texte
// inattendu.
func FuzzProtocol(f *testing.F) {
	for _, s := range []string{`{"v":1}`, `{"v":1,"error":"target_refused"}`, `{"v":1,"error":"<script>"}`, `{"v":2}`, `{"v":1,"port":70000}`, "", "x", strings.Repeat("a", 5000)} {
		f.Add([]byte(s + "\n"))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := readResponse(newReader(bytes.NewReader(data)))
		if err != nil && !codes[codeOf(err)] && codeOf(err) != CodeProtocol {
			t.Fatal(err)
		}
		if w := word(r.Version); strings.ContainsAny(w, "<>\" \n") || len(w) > 40 {
			t.Fatal(w)
		}
	})
}
