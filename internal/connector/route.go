package connector

import (
	"net"
	"strconv"

	"gatewarden/internal/host"
	"gatewarden/internal/stream"
)

// Route est une cible à joindre par un connecteur.
type Route struct {
	ConnectorID int64
	Network     string // tcp ou udp
	Target      string // hôte:port, vu du connecteur
}

// HostRoute renvoie la route vers la cible de h ; ok est faux si elle se joint
// directement.
func HostRoute(h host.Host) (r Route, ok bool) {
	if h.Kind != host.KindProxy || h.ConnectorID == nil {
		return r, false
	}
	return Route{*h.ConnectorID, "tcp", net.JoinHostPort(h.TargetHost, strconv.Itoa(h.TargetPort))}, true
}

// StreamRoute fait de même pour un stream.
func StreamRoute(x stream.Stream) (r Route, ok bool) {
	if x.ConnectorID == nil {
		return r, false
	}
	return Route{*x.ConnectorID, x.Protocol, net.JoinHostPort(x.TargetHost, strconv.Itoa(x.TargetPort))}, true
}

// Routes renvoie celles que demandent les sites et les streams activés.
func Routes(hosts []host.Host, streams []stream.Stream) []Route {
	var out []Route
	for _, h := range hosts {
		if r, ok := HostRoute(h); ok && h.Enabled {
			out = append(out, r)
		}
	}
	for _, x := range streams {
		if r, ok := StreamRoute(x); ok && x.Enabled {
			out = append(out, r)
		}
	}
	return out
}
