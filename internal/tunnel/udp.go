package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxDatagram    = 65535
	maxUDPSessions = maxAgentUDP / 2  // par stream : un seul ne prive pas les autres du connecteur
	udpIdle        = 60 * time.Second // silence qui ferme une session
	udpQueue       = 64               // paquets gardés le temps d'ouvrir la session
)

// udpSession relie un visiteur d'un stream à la cible.
type udpSession struct {
	packets chan []byte
	last    atomic.Int64 // dernier paquet, dans un sens ou l'autre (nanosecondes)
	cancel  context.CancelFunc
}

// touch note une activité.
func (s *udpSession) touch() { s.last.Store(time.Now().UnixNano()) }

// udpRelay répartit les paquets d'un port local entre des sessions, une par visiteur :
// Caddy emploie un port différent pour chacun.
type udpRelay struct {
	gateway *Gateway
	route   Route
	local   net.PacketConn
	idle    time.Duration
	limit   int

	mu       sync.Mutex
	sessions map[netip.AddrPort]*udpSession
}

// openUDP relaie un port de la boucle locale vers la cible de r. Caddy ne saurait pas
// recevoir de réponse par une socket Unix en UDP.
func (g *Gateway) openUDP(r Route) (*relay, error) {
	return g.listenUDP(r, udpIdle, maxUDPSessions)
}

// listenUDP est openUDP, avec les limites données.
func (g *Gateway) listenUDP(r Route, idle time.Duration, limit int) (*relay, error) {
	local, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	x := &udpRelay{gateway: g, route: r, local: local, idle: idle, limit: limit, sessions: map[netip.AddrPort]*udpSession{}}
	ctx, cancel := context.WithCancel(context.Background())
	go x.receive(ctx)
	return &relay{address: "udp/" + local.LocalAddr().String(), close: func() {
		cancel()
		local.Close()
	}}, nil
}

// receive lit les paquets de Caddy et les confie à leur session.
func (x *udpRelay) receive(ctx context.Context) {
	buffer := make([]byte, maxDatagram)
	for {
		n, from, err := x.local.ReadFrom(buffer)
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			continue // un port de visiteur déjà fermé
		}
		s := x.session(ctx, from.(*net.UDPAddr).AddrPort())
		s.touch()
		select {
		case s.packets <- append([]byte(nil), buffer[:n]...):
		default: // la cible ne suit pas : le paquet est perdu, comme sur un réseau
		}
	}
}

// session renvoie la session de from, au besoin nouvelle. La plus ancienne cède sa
// place quand il y en a trop.
func (x *udpRelay) session(ctx context.Context, from netip.AddrPort) *udpSession {
	x.mu.Lock()
	defer x.mu.Unlock()
	if s := x.sessions[from]; s != nil {
		return s
	}
	if len(x.sessions) >= x.limit {
		var oldest netip.AddrPort
		for a, s := range x.sessions {
			if o := x.sessions[oldest]; o == nil || s.last.Load() < o.last.Load() {
				oldest = a
			}
		}
		x.sessions[oldest].cancel()
		delete(x.sessions, oldest)
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &udpSession{packets: make(chan []byte, udpQueue), cancel: cancel}
	x.sessions[from] = s
	go func() {
		x.run(ctx, s, from)
		cancel()
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.sessions[from] == s {
			delete(x.sessions, from)
		}
	}()
	return s
}

// run relaie une session jusqu'à son silence, ou à la perte du connecteur.
func (x *udpRelay) run(ctx context.Context, s *udpSession, from netip.AddrPort) {
	control, err := x.gateway.dial(ctx, x.route)
	if err != nil {
		return
	}
	defer control.Close()
	l := x.gateway.link(x.route.ConnectorID)
	if l == nil || control.answer.Port == 0 {
		return
	}
	remote, err := l.net.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(l.connector.Address, uint16(control.answer.Port)))
	if err != nil {
		return
	}
	defer remote.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { // le connecteur ferme la session, ou le tunnel tombe
		io.Copy(io.Discard, control.reader)
		cancel()
	}()
	go func() {
		buffer := make([]byte, maxDatagram)
		for {
			n, err := remote.Read(buffer)
			if err != nil {
				return
			}
			s.touch()
			x.local.WriteTo(buffer[:n], net.UDPAddrFromAddrPort(from))
		}
	}()
	tick := time.NewTicker(max(x.idle/4, time.Millisecond))
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case packet := <-s.packets:
			remote.Write(packet)
		case <-tick.C:
			if time.Since(time.Unix(0, s.last.Load())) > x.idle {
				return
			}
		}
	}
}
