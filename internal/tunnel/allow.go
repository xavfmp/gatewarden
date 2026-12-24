package tunnel

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Allow limite ce qu'un connecteur accepte de joindre. Elle est réglée là-bas
// (GATEWARDEN_ALLOW) : Gatewarden ne peut pas la contourner. Vide, elle permet tout.
type Allow []allowRule

// allowRule permet un nom, ou un réseau, sur un port (0 : tous).
type allowRule struct {
	name   string // en minuscules ; vide pour un réseau
	prefix netip.Prefix
	port   int
}

// ParseAllow lit une liste séparée par des virgules : « jellyfin:8096 »,
// « 192.168.1.10:* », « 192.168.1.0/24:80 », « [fd00::1]:443 ». Une faute est une
// erreur : la règle ignorée laisserait croire à une limite qui n'existe pas.
func ParseAllow(s string) (Allow, error) {
	var out Allow
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	for _, item := range strings.Split(s, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		bad := fmt.Errorf("« nom:port », « adresse:port » ou « réseau:port » attendu, * pour tous les ports, reçu %q", item)
		i := strings.LastIndexByte(item, ':')
		if i <= 0 {
			return nil, bad
		}
		var rule allowRule
		if port := item[i+1:]; port != "*" {
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 {
				return nil, bad
			}
			rule.port = n
		}
		name := item[:i]
		bracketed := strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]")
		if bracketed {
			name = name[1 : len(name)-1]
		}
		if strings.Contains(name, ":") && !bracketed {
			return nil, bad // une adresse IPv6 sans crochets est ambiguë
		}
		if prefix, err := netip.ParsePrefix(name); err == nil {
			rule.prefix = prefix.Masked()
		} else if ip, err := netip.ParseAddr(name); err == nil {
			rule.prefix = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())
		} else if name == "" || strings.ContainsAny(name, " /*[]:") || strings.Trim(name, "0123456789.") == "" {
			return nil, bad // « 192.168.1 » n'est pas un nom
		} else {
			rule.name = strings.TrimSuffix(name, ".")
		}
		out = append(out, rule)
	}
	return out, nil
}

// named dit si le nom demandé est permis, quelle que soit son adresse.
func (a Allow) named(name string, port int) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for _, r := range a {
		if r.name != "" && r.name == name && (r.port == 0 || r.port == port) {
			return true
		}
	}
	return a == nil
}

// address dit si l'adresse réellement jointe est permise.
func (a Allow) address(ip netip.Addr, port int) bool {
	for _, r := range a {
		if r.name == "" && r.prefix.Contains(ip.Unmap()) && (r.port == 0 || r.port == port) {
			return true
		}
	}
	return a == nil
}

// splitTarget lit « hôte:port ».
func splitTarget(target string) (name string, port int, ok bool) {
	name, text, err := net.SplitHostPort(target)
	if err != nil || name == "" {
		return "", 0, false
	}
	port, err = strconv.Atoi(text)
	return name, port, err == nil && port > 0 && port <= 65535
}
