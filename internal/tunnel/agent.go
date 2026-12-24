package tunnel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"gatewarden/internal/auth"
	"gatewarden/internal/connector"
)

// Connexions relayées à la fois, qui bornent la mémoire. Les sessions UDP sont comptées à
// part : un stream très sollicité ne doit pas fermer les sites. Chacune retient deux
// tampons de la taille du plus grand paquet, soit 128 Mio pour toutes.
const (
	maxAgentTCP = 4096
	maxAgentUDP = 1000
)

// maxRetry est l'attente la plus longue entre deux appels à un Gatewarden muet.
const maxRetry = 30 * time.Second

// Agent est le bout distant d'un tunnel : il joint, de là où il est, ce que
// Gatewarden lui demande.
type Agent struct {
	Token   connector.Token
	Allow   Allow
	Version string
	Logf    func(format string, args ...any)
	// Resolver résout le nom des cibles et celui de Gatewarden ; celui du système si nil.
	Resolver *net.Resolver

	net      *netstack.Net
	received func() int64 // octets reçus de Gatewarden
	conns    connSet
	lastSeen atomic.Int64 // date Unix en nanosecondes ; 0 : jamais
	instance string
	next     int // adresse de Gatewarden à essayer, s'il en a plusieurs

	maxTCP, maxUDP int64 // limites ; celles du programme si 0
	tcp, udp       atomic.Int64
}

// Connected dit si Gatewarden s'est manifesté récemment.
func (a *Agent) Connected() bool {
	return time.Since(time.Unix(0, a.lastSeen.Load())) < silence
}

// Run tient le tunnel jusqu'à la fin de ctx.
func (a *Agent) Run(ctx context.Context) error {
	if a.Resolver == nil {
		a.Resolver = net.DefaultResolver
	}
	a.maxTCP, a.maxUDP = cmp.Or(a.maxTCP, maxAgentTCP), cmp.Or(a.maxUDP, maxAgentUDP)
	a.instance = auth.NewToken()[:16]
	tun, network, err := netstack.CreateNetTUN([]netip.Addr{a.Token.Address}, nil, mtu)
	if err != nil {
		return err
	}
	a.net = network
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	a.received = func() int64 { return received(dev, a.Token.Server.Hex()) }
	defer dev.Close()
	defer a.conns.end()
	if err := dev.IpcSet("private_key=" + a.Token.Private.Hex() + "\n"); err != nil {
		return err
	}
	if err := dev.Up(); err != nil {
		return err
	}
	listener, err := network.ListenTCP(&net.TCPAddr{Port: agentPort})
	if err != nil {
		return err
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go a.serve(ctx, c.(halfCloser))
		}
	}()
	a.keepCalling(ctx, dev)
	return nil
}

// keepCalling appelle Gatewarden, puis de nouveau dès qu'il se tait : son adresse a pu
// changer, ou il a redémarré et ne sait plus où nous trouver.
func (a *Agent) keepCalling(ctx context.Context, dev *device.Device) {
	var called time.Time
	wait, connected, complained := silence, false, false
	a.Logf("appel de Gatewarden sur %s", a.Token.Endpoint)
	for {
		if up := a.Connected(); up && !connected {
			a.Logf("connecté à Gatewarden")
			connected, complained, wait = true, false, silence
		} else if !up {
			if connected {
				a.Logf("Gatewarden ne répond plus")
				a.conns.closeAll()
				connected, called = false, time.Time{}
			}
			if time.Since(called) > wait {
				if !called.IsZero() {
					if !complained {
						a.Logf("Gatewarden ne répond pas sur %s : port UDP fermé, adresse changée, ou jeton renouvelé ou désactivé ?", a.Token.Endpoint)
						complained = true
					}
					wait = min(2*wait, maxRetry)
					a.next++
				}
				if err := a.call(ctx, dev); err != nil && !complained {
					a.Logf("%v", err)
					complained = true
				}
				called = time.Now()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// call relance le tunnel à neuf, vers l'adresse actuelle de Gatewarden. Remettre le
// pair efface les clés de session et provoque aussitôt un appel.
func (a *Agent) call(ctx context.Context, dev *device.Device) error {
	name, port, ok := splitTarget(a.Token.Endpoint)
	if !ok {
		return connector.ErrTokenInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, answerDelay)
	defer cancel()
	addresses, err := a.lookup(ctx, name)
	if err != nil {
		return fmt.Errorf("adresse de Gatewarden introuvable : %w", err)
	}
	return dev.IpcSet(fmt.Sprintf("replace_peers=true\npublic_key=%s\npreshared_key=%s\nendpoint=%s\nallowed_ip=%s/32\npersistent_keepalive_interval=25\n",
		a.Token.Server.Hex(), a.Token.Shared.Hex(), netip.AddrPortFrom(addresses[a.next%len(addresses)], uint16(port)), connector.GatewayAddress))
}

// lookup renvoie au moins une adresse de name, IPv4 d'abord : c'est la plus sûre
// d'exister des deux côtés.
func (a *Agent) lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(name); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	all, err := a.Resolver.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return nil, err
	}
	var v4, v6 []netip.Addr
	for _, ip := range all {
		if ip = ip.Unmap(); ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	return append(v4, v6...), nil
}

// serve répond à une demande de Gatewarden. Lui seul peut nous joindre : le tunnel
// n'accepte que son adresse.
func (a *Agent) serve(ctx context.Context, c halfCloser) {
	defer c.Close()
	defer a.conns.add(c)()
	c.SetDeadline(time.Now().Add(answerDelay))
	r := newReader(c)
	var req request
	if err := readLine(r, &req); err != nil || req.V != protocolVersion {
		return
	}
	answer := response{V: protocolVersion}
	open, limit := &a.tcp, a.maxTCP
	if req.Network == networkUDP {
		open, limit = &a.udp, a.maxUDP
	}
	if req.Network != networkControl {
		defer open.Add(-1)
		if open.Add(1) > limit {
			answer.Error = CodeBusy
			writeLine(c, answer)
			return
		}
	}
	switch req.Network {
	case networkControl:
		answer.Version, answer.Instance = a.Version, a.instance
		if writeLine(c, answer) != nil {
			return
		}
		// Chaque ligne reçue est renvoyée ; le silence ferme la connexion.
		alive := func() { a.lastSeen.Store(time.Now().UnixNano()) }
		alive()
		c.SetDeadline(time.Time{})
		r.Reset(lively{Conn: c, received: a.received, alive: alive})
		for {
			line, err := r.ReadSlice('\n')
			if err != nil {
				return
			}
			if _, err := c.Write(line); err != nil {
				return
			}
		}
	case networkTCP:
		target, code := a.dial(ctx, "tcp", req.Target)
		if code != "" {
			answer.Error = code
			c.SetDeadline(time.Now().Add(answerDelay))
			writeLine(c, answer)
			return
		}
		defer target.Close()
		defer a.conns.add(target)()
		c.SetDeadline(time.Time{})
		if writeLine(c, answer) == nil {
			pipe(target.(*net.TCPConn), c, r)
		}
	case networkUDP:
		a.serveUDP(ctx, c, req.Target, answer)
	}
}

// serveUDP ouvre une session : un port du tunnel relié à la cible, tant que Gatewarden
// garde c ouverte.
func (a *Agent) serveUDP(ctx context.Context, c halfCloser, address string, answer response) {
	target, code := a.dial(ctx, "udp", address)
	if code != "" {
		answer.Error = code
		writeLine(c, answer)
		return
	}
	defer target.Close()
	defer a.conns.add(target)()
	inside, err := a.net.ListenUDP(&net.UDPAddr{IP: a.Token.Address.AsSlice()})
	if err != nil {
		return
	}
	defer inside.Close()
	defer a.conns.add(inside)()
	answer.Port = inside.LocalAddr().(*net.UDPAddr).Port
	c.SetDeadline(time.Time{})
	if writeLine(c, answer) != nil {
		return
	}
	var visitor atomic.Pointer[net.UDPAddr] // le bout de Gatewarden, connu au premier paquet
	go func() {
		buffer := make([]byte, maxDatagram)
		for {
			n, from, err := inside.ReadFrom(buffer)
			if err != nil {
				return
			}
			visitor.Store(from.(*net.UDPAddr))
			target.Write(buffer[:n]) // perdu comme sur un réseau si la cible est absente
		}
	}()
	go func() {
		buffer := make([]byte, maxDatagram)
		for {
			n, err := target.Read(buffer)
			if errors.Is(err, syscall.ECONNREFUSED) {
				continue // la cible redémarre peut-être
			} else if err != nil {
				return
			}
			if to := visitor.Load(); to != nil {
				inside.WriteTo(buffer[:n], to)
			}
		}
	}()
	io.Copy(io.Discard, c) // jusqu'à ce que Gatewarden ferme la session
}

// dial joint address, ou renvoie le code de l'échec. Les adresses permises sont
// vérifiées après résolution : c'est bien celle qui l'a été qui est jointe.
func (a *Agent) dial(ctx context.Context, network, address string) (net.Conn, string) {
	name, port, ok := splitTarget(address)
	if !ok {
		return nil, CodeProtocol
	}
	ctx, cancel := context.WithTimeout(ctx, answerDelay-500*time.Millisecond) // répondre avant que Gatewarden ne renonce
	defer cancel()
	addresses, err := a.lookup(ctx, name)
	if err != nil {
		var dns *net.DNSError
		// Bien des serveurs répondent par une erreur à un nom qu'ils ne connaissent pas.
		if errors.As(err, &dns) && !dns.IsTimeout {
			return nil, CodeUnknownName
		}
		return nil, dialCode(err)
	}
	code := CodeNotAllowed
	named := a.Allow.named(name, port)
	for _, ip := range addresses {
		if !named && !a.Allow.address(ip, port) {
			continue
		}
		var d net.Dialer
		c, err := d.DialContext(ctx, network, netip.AddrPortFrom(ip, uint16(port)).String())
		if err == nil {
			return c, ""
		}
		code = dialCode(err)
	}
	return nil, code
}

// dialCode traduit un échec de connexion.
func dialCode(err error) string {
	var network net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return CodeRefused
	case errors.As(err, &network) && network.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return CodeTimeout
	}
	return CodeUnreachable
}
