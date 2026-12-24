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
	port := u.Port()
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "invalid_url"
		}
	}
	// Les ports 80 et 443 reviennent ici ; un autre port est un autre service.
	if (port == "" || port == "80" || port == "443") && slices.ContainsFunc(h.Domains, func(d string) bool { return Covers(d, name) }) {
		return "redirect_loop"
	}
	return ""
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
