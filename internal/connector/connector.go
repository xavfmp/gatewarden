// Package connector décrit les connecteurs : de petits conteneurs lancés près de
// services distants, qui appellent Gatewarden en WireGuard. Le tunnel lui-même est
// dans internal/tunnel.
package connector

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

	"gatewarden/internal/host"
)

// maxName borne le nom d'un connecteur.
const maxName = 100

// Connector est un bout distant. Les clés ne sortent jamais par l'API.
type Connector struct {
	ID      int64      `json:"id"`
	Name    string     `json:"name"`
	Enabled bool       `json:"enabled"`
	Version int        `json:"version"` // refuse d'écraser une modification plus récente
	Address netip.Addr `json:"-"`       // dans le tunnel
	Public  Key        `json:"-"`
	Shared  Key        `json:"-"`
}

// Settings est le bout de Gatewarden, commun à tous les connecteurs.
type Settings struct {
	Private  Key    `json:"-"`        // nulle tant qu'aucun connecteur n'a existé
	Endpoint string `json:"endpoint"` // adresse publique annoncée, « hôte:port » ; vide au départ
	Version  int    `json:"version"`
}

// network est la plage du tunnel. Réservée aux essais de matériel, elle n'est
// employée par aucun réseau domestique ; elle reste de toute façon en mémoire, aux
// deux bouts.
var network = [3]byte{198, 18, 77}

// GatewayAddress est l'adresse de Gatewarden dans le tunnel.
var GatewayAddress = address(1)

// address renvoie l'adresse numéro n de la plage.
func address(n byte) netip.Addr {
	return netip.AddrFrom4([4]byte{network[0], network[1], network[2], n})
}

// FreeAddress renvoie la première adresse de connecteur absente de used ; ok est
// faux si les 253 sont prises.
func FreeAddress(used []netip.Addr) (free netip.Addr, ok bool) {
	taken := map[netip.Addr]bool{}
	for _, a := range used {
		taken[a] = true
	}
	for n := byte(2); n < 255; n++ {
		if a := address(n); !taken[a] {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// Normalize retire les espaces autour de la saisie.
func (c *Connector) Normalize() { c.Name = strings.TrimSpace(c.Name) }

// hidden dit si r ne se voit pas : contrôle, séparateur de lignes, mise en forme.
func hidden(r rune) bool { return !unicode.IsGraphic(r) }

// Validate renvoie les saisies refusées, au plus une par champ.
func (c Connector) Validate() []host.FieldError {
	if c.Name == "" {
		return []host.FieldError{{Field: "name", Code: "required"}}
	}
	// Le nom est écrit dans un commentaire du fichier Compose : ni fin de ligne, sous
	// aucune de ses formes, ni caractère invisible.
	if len(c.Name) > maxName || strings.ContainsFunc(c.Name, hidden) {
		return []host.FieldError{{Field: "name", Code: "invalid"}}
	}
	return nil
}

// NormalizeEndpoint met une adresse publique sous la forme « hôte:port », port par
// défaut compris. ok est faux si elle ne mènerait nulle part depuis une autre
// machine. Une adresse privée convient : le connecteur peut être sur le même réseau.
func NormalizeEndpoint(s string, defaultPort int) (endpoint string, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	name, port := s, strconv.Itoa(defaultPort)
	// Une adresse IPv6 sans port contient aussi des « : ».
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		name = strings.Trim(s, "[]")
	} else if h, p, err := net.SplitHostPort(s); err == nil {
		name, port = h, p
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || !host.ValidTarget(name) || name == "localhost" {
		return "", false
	}
	if ip, err := netip.ParseAddr(name); err == nil && (ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast()) {
		return "", false
	}
	return net.JoinHostPort(name, strconv.Itoa(n)), true
}
