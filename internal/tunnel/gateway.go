package tunnel

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"gatewarden/internal/connector"
)

// patience est le temps pendant lequel on attend un connecteur qui vient de se taire
// avant d'échouer. Au-delà, l'échec est immédiat : inutile de faire languir chaque
// visiteur.
const patience = 30 * time.Second

// Route est une cible à joindre par un connecteur.
type Route = connector.Route

// State est ce que la base demande aux tunnels.
type State struct {
	Key        connector.Key // privée, de Gatewarden
	Connectors []connector.Connector
	Routes     []Route
}

// Status est l'état d'un connecteur, tel que l'interface le montre.
type Status struct {
	Connected bool   `json:"connected"`
	LastSeen  int64  `json:"lastSeen"`  // en millisecondes ; 0 : pas depuis le démarrage
	Address   string `json:"address"`   // d'où il appelle
	Version   string `json:"version"`   // du connecteur
	Duplicate bool   `json:"duplicate"` // deux connecteurs emploient le même jeton
	Received  int64  `json:"received"`  // octets, depuis le démarrage
	Sent      int64  `json:"sent"`
}

// Gateway est le bout de Gatewarden : un port UDP pour tous les connecteurs, et une
// porte locale par cible, que Caddy joint comme n'importe quelle autre.
type Gateway struct {
	port int
	dir  string // sockets Unix des cibles TCP

	mu     sync.Mutex
	dev    *device.Device // nil tant qu'aucun connecteur n'existe
	net    *netstack.Net
	key    connector.Key
	links  map[int64]*link
	relays map[Route]*relay
	err    error // échec de l'ouverture du port
}

// NewGateway prépare le bout de Gatewarden, sans rien ouvrir. port 0 : aucun connecteur
// ne pourra appeler. dir est vidé.
func NewGateway(port int, dir string) (*Gateway, error) {
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Gateway{port: port, dir: dir, links: map[int64]*link{}, relays: map[Route]*relay{}}, nil
}

// Port est le port UDP d'écoute, 0 s'il n'y en a pas.
func (g *Gateway) Port() int { return g.port }

// Err renvoie l'échec de l'ouverture du port, ou nil.
func (g *Gateway) Err() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.err
}

// Open ouvre les portes de routes qui manquent, sans rien fermer, et renvoie l'adresse
// à donner à Caddy pour chacune. Une porte ouverte sans connecteur refuse les
// connexions : Caddy répond 502.
func (g *Gateway) Open(routes []Route) (map[Route]string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[Route]string{}
	for _, r := range routes {
		x := g.relays[r]
		if x == nil {
			var err error
			if x, err = g.openRelay(r); err != nil {
				return nil, fmt.Errorf("relais vers %s : %w", r.Target, err)
			}
			g.relays[r] = x
		}
		out[r] = x.address
	}
	return out, nil
}

// Apply met les connecteurs et les portes dans l'état s, en ne touchant qu'à ce qui
// change : les autres tunnels continuent. Un port impossible à ouvrir n'empêche pas
// Gatewarden de servir ses autres sites (voir Err).
func (g *Gateway) Apply(s State) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	wanted := map[Route]bool{}
	for _, r := range s.Routes {
		wanted[r] = true
	}
	for r, x := range g.relays {
		if !wanted[r] {
			x.close()
			delete(g.relays, r)
		}
	}
	if err := g.start(s); err != nil {
		g.err = err
		return err
	}
	g.err = nil
	if g.dev == nil {
		return nil
	}
	enabled := map[int64]connector.Connector{}
	for _, c := range s.Connectors {
		if c.Enabled {
			enabled[c.ID] = c
		}
	}
	for id, l := range g.links {
		c, ok := enabled[id]
		if ok && c.Public == l.connector.Public && c.Shared == l.connector.Shared && c.Address == l.connector.Address {
			delete(enabled, id)
			continue
		}
		l.stop()
		delete(g.links, id)
		if err := g.dev.IpcSet("public_key=" + l.connector.Public.Hex() + "\nremove=true\n"); err != nil {
			return err
		}
	}
	for id, c := range enabled {
		if err := g.dev.IpcSet(fmt.Sprintf("public_key=%s\npreshared_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\n",
			c.Public.Hex(), c.Shared.Hex(), c.Address)); err != nil {
			return err
		}
		dev, key := g.dev, c.Public.Hex()
		g.links[id] = newLink(g.net, c, func() int64 { return received(dev, key) })
	}
	return nil
}

// start ouvre le port UDP, au premier connecteur seulement. Il reste ouvert ensuite.
func (g *Gateway) start(s State) error {
	if g.port == 0 || len(s.Connectors) == 0 && g.dev == nil || g.dev != nil && g.key == s.Key {
		return nil
	}
	if g.dev != nil { // la clé a changé : aucun tunnel ne survit
		g.stopDevice()
	}
	tun, network, err := netstack.CreateNetTUN([]netip.Addr{connector.GatewayAddress}, nil, mtu)
	if err != nil {
		return err
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	err = dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", s.Key.Hex(), g.port))
	if err == nil {
		err = dev.Up()
	}
	if err != nil {
		dev.Close()
		return fmt.Errorf("port UDP %d : %w", g.port, err)
	}
	g.dev, g.net, g.key = dev, network, s.Key
	return nil
}

// stopDevice ferme le port et tous les tunnels.
func (g *Gateway) stopDevice() {
	for id, l := range g.links {
		l.stop()
		delete(g.links, id)
	}
	if g.dev != nil {
		g.dev.Close()
		g.dev = nil
	}
}

// Close ferme tout.
func (g *Gateway) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for r, x := range g.relays {
		x.close()
		delete(g.relays, r)
	}
	g.stopDevice()
}

// link renvoie le tunnel vers le connecteur id, ou nil.
func (g *Gateway) link(id int64) *link {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.links[id]
}

// dial joint la cible de r par son connecteur.
func (g *Gateway) dial(ctx context.Context, r Route) (*remoteConn, error) {
	l := g.link(r.ConnectorID)
	if l == nil {
		return nil, &TargetError{CodeOffline}
	}
	return l.dial(ctx, r.Network, r.Target)
}

// Dial joint la cible de r. L'erreur est une *TargetError. En UDP, seul le nom est
// vérifié : une cible muette ne se distingue pas d'une cible absente.
func (g *Gateway) Dial(ctx context.Context, r Route) (net.Conn, error) {
	c, err := g.dial(ctx, r)
	if err != nil {
		return nil, err // surtout pas un *remoteConn nul
	}
	return c, nil
}

// Status renvoie l'état de chaque connecteur activé.
func (g *Gateway) Status() map[int64]Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[int64]Status{}
	peers := map[string]Status{}
	if g.dev != nil {
		text, _ := g.dev.IpcGet()
		var key string
		for _, line := range strings.Split(text, "\n") {
			name, value, _ := strings.Cut(line, "=")
			p := peers[key]
			switch name {
			case "public_key":
				key = value
				continue
			case "endpoint":
				if ap, err := netip.ParseAddrPort(value); err == nil {
					p.Address = ap.Addr().Unmap().String()
				}
			case "rx_bytes":
				p.Received, _ = strconv.ParseInt(value, 10, 64)
			case "tx_bytes":
				p.Sent, _ = strconv.ParseInt(value, 10, 64)
			default:
				continue
			}
			peers[key] = p
		}
	}
	for id, l := range g.links {
		s := peers[l.connector.Public.Hex()]
		l.status(&s)
		out[id] = s
	}
	return out
}

// link est le tunnel vers un connecteur, et ce qu'on sait de lui.
type link struct {
	connector connector.Connector
	net       *netstack.Net
	received  func() int64 // octets reçus de lui
	cancel    context.CancelFunc
	conns     connSet

	mu        sync.Mutex
	up        bool
	changed   chan struct{} // fermé quand up change
	downSince time.Time
	lastSeen  time.Time
	version   string
	instance  string               // la dernière qui a répondu
	instances map[string]time.Time // vues récemment, pour repérer un jeton employé deux fois
	duplicate time.Time            // dernière preuve d'un double emploi
}

// newLink surveille le connecteur c.
func newLink(network *netstack.Net, c connector.Connector, received func() int64) *link {
	ctx, cancel := context.WithCancel(context.Background())
	l := &link{connector: c, net: network, received: received, cancel: cancel, changed: make(chan struct{}), downSince: time.Now(), instances: map[string]time.Time{}}
	go l.watch(ctx)
	return l
}

// stop arrête la surveillance et ferme les connexions.
func (l *link) stop() {
	l.cancel()
	l.conns.end()
}

// setUp note l'état du tunnel.
func (l *link) setUp(up bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.up != up {
		l.up = up
		l.downSince = time.Now()
		close(l.changed)
		l.changed = make(chan struct{})
	}
}

// status complète s.
func (l *link) status(s *Status) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s.Connected, s.Version = l.up, l.version
	if !l.lastSeen.IsZero() {
		s.LastSeen = l.lastSeen.UnixMilli()
	}
	s.Duplicate = !l.duplicate.IsZero() && time.Since(l.duplicate) < 5*time.Minute
}

// watch garde la connexion de contrôle ouverte. Quand elle tombe, tout ce qui passait
// par le tunnel est fermé : sans cela, une connexion déjà établie resterait muette.
func (l *link) watch(ctx context.Context) {
	for ctx.Err() == nil {
		l.control(ctx)
		l.setUp(false)
		l.conns.closeAll()
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// control ouvre la connexion de contrôle et la surveille jusqu'à ce qu'elle tombe.
func (l *link) control(ctx context.Context) {
	c, err := l.request(ctx, request{V: protocolVersion, Network: networkControl})
	if err != nil {
		return
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	l.greet(word(c.answer.Version), word(c.answer.Instance))
	l.seen()
	c.reader.Reset(lively{Conn: c.halfCloser, received: l.received, alive: l.seen})
	for {
		if _, err := c.Write([]byte("ping\n")); err != nil {
			return
		}
		if line, err := c.reader.ReadSlice('\n'); err != nil || string(line) != "ping\n" {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pingInterval):
		}
	}
}

// greet note qui a répondu.
func (l *link) greet(version, instance string) {
	l.mu.Lock()
	l.version = version
	now := time.Now()
	for other, seen := range l.instances {
		if now.Sub(seen) > 5*time.Minute {
			delete(l.instances, other)
		}
	}
	// Un connecteur relancé change d'instance, sans jamais revenir à l'ancienne ; deux
	// connecteurs alternent.
	_, known := l.instances[instance]
	if known && instance != l.instance {
		l.duplicate = now
	}
	if known || len(l.instances) < 16 {
		l.instances[instance] = now
	}
	l.instance = instance
	l.mu.Unlock()
	l.setUp(true)
}

// seen note que le connecteur vient de répondre.
func (l *link) seen() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lastSeen = time.Now()
}

// wait attend que le connecteur réponde, s'il s'est tu depuis peu.
func (l *link) wait(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, answerDelay)
	defer cancel()
	for {
		l.mu.Lock()
		up, changed, down := l.up, l.changed, time.Since(l.downSince)
		l.mu.Unlock()
		if up {
			return nil
		}
		if down > patience {
			return &TargetError{CodeOffline}
		}
		select {
		case <-ctx.Done():
			return &TargetError{CodeOffline}
		case <-changed:
		}
	}
}

// remoteConn est une connexion acceptée par un connecteur.
type remoteConn struct {
	halfCloser
	reader *bufio.Reader // a pu lire d'avance
	answer response
	forget func()
}

// Read lit ce qu'envoie la cible.
func (c *remoteConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// Close ferme la connexion et l'oublie.
func (c *remoteConn) Close() error {
	c.forget()
	return c.halfCloser.Close()
}

// dial demande au connecteur de joindre target.
func (l *link) dial(ctx context.Context, network, target string) (*remoteConn, error) {
	if err := l.wait(ctx); err != nil {
		return nil, err
	}
	return l.request(ctx, request{V: protocolVersion, Network: network, Target: target})
}

// request ouvre une connexion dans le tunnel et y échange req et sa réponse.
func (l *link) request(ctx context.Context, req request) (*remoteConn, error) {
	ctx, cancel := context.WithTimeout(ctx, answerDelay)
	defer cancel()
	raw, err := l.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(l.connector.Address, agentPort))
	if err != nil {
		return nil, &TargetError{CodeOffline}
	}
	c := &remoteConn{halfCloser: raw, reader: newReader(raw)}
	c.forget = l.conns.add(raw)
	raw.SetDeadline(time.Now().Add(answerDelay))
	stop := context.AfterFunc(ctx, func() { raw.SetDeadline(time.Unix(1, 0)) }) // abandonné : ne plus attendre
	defer stop()
	if err := writeLine(raw, req); err != nil {
		c.Close()
		return nil, &TargetError{CodeOffline}
	}
	if c.answer, err = readResponse(c.reader); err != nil {
		c.Close()
		return nil, err
	}
	if !stop() {
		c.Close()
		return nil, &TargetError{CodeOffline}
	}
	raw.SetDeadline(time.Time{})
	return c, nil
}

// socketName nomme la socket d'une route : court, et propre à elle.
func socketName(r Route) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d %s %s", r.ConnectorID, r.Network, r.Target))
	return hex.EncodeToString(sum[:12]) + ".sock"
}

// relay est la porte locale d'une route.
type relay struct {
	address string // telle que Caddy l'attend
	close   func()
}

// openRelay ouvre la porte de r.
func (g *Gateway) openRelay(r Route) (*relay, error) {
	switch r.Network {
	case networkTCP:
		return g.openTCP(r)
	case networkUDP:
		return g.openUDP(r)
	}
	return nil, errors.New("réseau inconnu")
}

// maxRouteTCP est le nombre de connexions relayées à la fois vers une même cible. La moitié
// de ce que le connecteur accepte : saturer un site ne coupe pas les autres. Réglable par
// les tests.
var maxRouteTCP int64 = maxAgentTCP / 2

// openTCP relaie une socket Unix vers la cible de r.
func (g *Gateway) openTCP(r Route) (*relay, error) {
	path := filepath.Join(g.dir, socketName(r))
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	var open atomic.Int64
	go func() {
		for {
			c, err := listener.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			} else if err != nil { // plus de descripteur, par exemple
				time.Sleep(100 * time.Millisecond)
				continue
			}
			go func() {
				defer c.Close()
				defer open.Add(-1)
				if open.Add(1) > maxRouteTCP {
					return // Caddy répond 502
				}
				remote, err := g.dial(context.Background(), r)
				if err != nil {
					return // Caddy répond 502
				}
				defer remote.Close()
				pipe(c.(*net.UnixConn), remote, remote)
			}()
		}
	}()
	// Une connexion déjà relayée va jusqu'à sa fin, comme avec toute cible retirée.
	return &relay{address: "unix/" + path, close: func() { listener.Close() }}, nil
}
