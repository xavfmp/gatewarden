package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// network est le réseau d'un bout du tunnel, tenu en mémoire : ni interface, ni droit
// particulier sur la machine. WireGuard y lit et y dépose des paquets (tun.Device) ;
// Gatewarden y ouvre des connexions, en IPv4 seulement.
//
// Il remplace tun/netstack de WireGuard, dont il reprend la construction. Celui-ci ferme
// le canal des paquets sortants alors que la pile peut encore y écrire : un paquet reçu
// pendant la fermeture faisait tomber tout le programme. Ici, ce canal n'est jamais fermé ;
// done dit à chacun de s'arrêter.
type network struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	out    chan *buffer.View // paquets que la pile envoie
	events chan tun.Event
	done   chan struct{} // fermé par Close
	once   sync.Once
}

// nic est le numéro de la seule interface de la pile.
const nic = 1

// newNetwork crée le réseau dont l'adresse est a.
func newNetwork(a netip.Addr) (tun.Device, *network, error) {
	n := &network{
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
			HandleLocal:        true,
		}),
		link:   channel.New(1024, mtu, ""),
		out:    make(chan *buffer.View),
		events: make(chan tun.Event, 1),
		done:   make(chan struct{}),
	}
	sack := tcpip.TCPSACKEnabled(true) // sans quoi une perte ralentit beaucoup un transfert
	if err := n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return nil, nil, fmt.Errorf("réseau du tunnel, SACK : %v", err)
	}
	n.link.AddNotify(n)
	if err := n.stack.CreateNIC(nic, n.link); err != nil {
		return nil, nil, fmt.Errorf("réseau du tunnel, interface : %v", err)
	}
	address := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix()}
	if err := n.stack.AddProtocolAddress(nic, address, stack.AddressProperties{}); err != nil {
		return nil, nil, fmt.Errorf("réseau du tunnel, adresse %v : %v", a, err)
	}
	n.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nic})
	n.events <- tun.EventUp
	return n, n, nil
}

// --- Du côté de WireGuard : tun.Device.

func (n *network) Name() (string, error)    { return "gatewarden", nil }
func (n *network) File() *os.File           { return nil }
func (n *network) Events() <-chan tun.Event { return n.events }
func (n *network) MTU() (int, error)        { return mtu, nil }
func (n *network) BatchSize() int           { return 1 }

// Read attend un paquet que la pile envoie.
func (n *network) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case view := <-n.out:
		defer view.Release()
		size, err := view.Read(bufs[0][offset:])
		if err != nil {
			return 0, err
		}
		sizes[0] = size
		return 1, nil
	case <-n.done:
		return 0, os.ErrClosed
	}
}

// Write remet à la pile les paquets reçus par le tunnel.
func (n *network) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		packet := b[offset:]
		if len(packet) == 0 {
			continue
		}
		if packet[0]>>4 != 4 {
			return 0, syscall.EAFNOSUPPORT
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
		n.link.InjectInbound(header.IPv4ProtocolNumber, p)
		p.DecRef()
	}
	return len(bufs), nil
}

// WriteNotify passe à Read le paquet que la pile vient d'envoyer. Elle l'appelle de
// plusieurs goroutines, y compris pendant et après Close.
func (n *network) WriteNotify() {
	p := n.link.Read()
	if p == nil {
		return
	}
	view := p.ToView()
	p.DecRef()
	select {
	case n.out <- view:
	case <-n.done:
		view.Release()
	}
}

// Close libère d'abord ceux qui lisent ou écrivent, puis arrête la pile et ses connexions.
func (n *network) Close() error {
	n.once.Do(func() {
		close(n.done)
		n.stack.RemoveNIC(nic)
		n.stack.Close()
		n.link.Close()
		close(n.events) // seul newNetwork y écrit
	})
	return nil
}

// --- Du côté de Gatewarden : des connexions.

// full traduit une adresse pour la pile.
func full(a netip.AddrPort) *tcpip.FullAddress {
	return &tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFromSlice(a.Addr().AsSlice()), Port: a.Port()}
}

// dialTCP ouvre une connexion vers a.
func (n *network) dialTCP(ctx context.Context, a netip.AddrPort) (*gonet.TCPConn, error) {
	if !a.Addr().Is4() {
		return nil, errors.New("adresse IPv4 attendue")
	}
	return gonet.DialContextTCP(ctx, n.stack, *full(a), ipv4.ProtocolNumber)
}

// listenTCP attend des connexions sur port.
func (n *network) listenTCP(port uint16) (net.Listener, error) {
	return gonet.ListenTCP(n.stack, tcpip.FullAddress{NIC: nic, Port: port}, ipv4.ProtocolNumber)
}

// dialUDP ouvre un échange avec a seulement.
func (n *network) dialUDP(a netip.AddrPort) (*gonet.UDPConn, error) {
	if !a.Addr().Is4() {
		return nil, errors.New("adresse IPv4 attendue")
	}
	return gonet.DialUDP(n.stack, nil, full(a), ipv4.ProtocolNumber)
}

// listenUDP ouvre un port libre sur l'adresse a.
func (n *network) listenUDP(a netip.Addr) (*gonet.UDPConn, error) {
	return gonet.DialUDP(n.stack, full(netip.AddrPortFrom(a, 0)), nil, ipv4.ProtocolNumber)
}
