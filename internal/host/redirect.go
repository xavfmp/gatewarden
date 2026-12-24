package host

import (
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// redirectCodes sont les codes HTTP proposés pour une redirection.
var redirectCodes = []int{301, 302, 307, 308}

// normalizeURL met l'adresse sous une forme sûre dans un en-tête Location : nom
// en minuscules et en punycode, caractères spéciaux encodés. Une adresse que
// redirectError refusera est rendue telle quelle.
func normalizeURL(s string) string {
	s = strings.TrimSpace(s)
	u, err := url.Parse(s)
	// L'encodage cacherait les accolades à la vérification.
	if err != nil || u.Host == "" || strings.ContainsAny(s, "{}") {
		return s
	}
	name, port := strings.ToLower(u.Hostname()), u.Port()
	if ascii, err := idna.Lookup.ToASCII(name); err == nil {
		name = ascii
	}
	if strings.Contains(name, ":") { // IPv6
		name = "[" + name + "]"
	}
	if port != "" {
		name += ":" + port
	}
	u.Host = name
	return u.String()
}

// redirectError renvoie le code du premier problème de l'adresse visée, ou "".
func (h Host) redirectError() string {
	// { et } désignent une variable de Caddy ; un fragment ne se combine pas avec
	// le chemin demandé, ni une requête quand on conserve la sienne.
	if strings.ContainsAny(h.RedirectURL, "{}#") || (h.KeepPath && strings.Contains(h.RedirectURL, "?")) {
		return "invalid_url"
	}
	u, err := url.Parse(h.RedirectURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return "invalid_url"
	}
	name := strings.TrimSuffix(u.Hostname(), ".")
	if _, err := netip.ParseAddr(name); err != nil && (strings.HasPrefix(name, "*") || !domainRE.MatchString(name)) {
		return "invalid_url"
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "invalid_url"
		}
	}
	if slices.Contains(h.Domains, ownTarget(u)) {
		return "redirect_loop"
	}
	return ""
}

// ownTarget renvoie le nom visé par u s'il est demandé sur le port 80 ou 443, qui
// reviennent à Gatewarden, sinon "" : un autre port est un autre service.
func ownTarget(u *url.URL) string {
	if port := u.Port(); port != "" && port != "80" && port != "443" {
		return ""
	}
	return strings.TrimSuffix(u.Hostname(), ".")
}

// WildcardTarget renvoie le nom visé par la redirection quand seul un joker de h
// le couvre, sinon "". Elle boucle alors, sauf si un autre hôte déclare ce nom :
// un nom exact l'emporte sur un joker. À l'appelant de le vérifier.
func (h Host) WildcardTarget() string {
	if h.Kind != KindRedirect {
		return ""
	}
	u, err := url.Parse(h.RedirectURL)
	if err != nil {
		return ""
	}
	name := ownTarget(u)
	if name == "" || slices.Contains(h.Domains, name) || !slices.ContainsFunc(h.Domains, func(d string) bool { return Covers(d, name) }) {
		return ""
	}
	return name
}

// Covers dit si domain, exact ou joker « *. », vaut pour name. Un joker ne vaut
// que pour une seule étiquette ; un joker n'est couvert que par lui-même.
func Covers(domain, name string) bool {
	if domain == name {
		return true
	}
	label, parent, ok := strings.Cut(name, ".")
	return ok && label != "*" && domain == "*."+parent
}
