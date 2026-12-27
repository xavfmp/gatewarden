package caddycfg

import (
	"errors"
	"slices"
	"strconv"

	"gatewarden/internal/host"
	"gatewarden/internal/portal"
)

// errNoPortal : un site réservé ne doit jamais être servi sans contrôle.
var errNoPortal = errors.New("site réservé sans portail")

// identityHeaders disent à la cible qui est connecté. Le portail seul les pose.
var identityHeaders = []string{"Remote-User", "Remote-Name", "Remote-Email", "Remote-Groups"}

// forgedHeaders sont retirés de toute requête d'un site réservé : beaucoup de
// serveurs confondent le tiret et le souligné.
var forgedHeaders = append([]string{"Remote_User", "Remote_Name", "Remote_Email", "Remote_Groups"}, identityHeaders...)

// portalCookieRE désigne les cookies du portail, que la cible n'a pas à connaître.
const portalCookieRE = `(^|;)\s*__Host-gw_[a-z]+=[^;]*`

// portalProxy relaie au portail une requête pour h, avec le rôle donné et les
// en-têtes de confiance extra.
func portalProxy(h host.Host, o Options, role string, extra object) object {
	set := object{portal.HeaderRole: []string{role}, portal.HeaderHost: []string{strconv.FormatInt(h.ID, 10)}}
	for name, value := range extra {
		set[name] = value
	}
	return object{
		"handler":   "reverse_proxy",
		"upstreams": []any{object{"dial": "unix/" + o.PortalSocket}},
		"headers":   object{"request": object{"set": set}},
		// Sans réponse, l'accès est refusé (504) au lieu d'attendre sans fin.
		"transport": object{"protocol": "http", "response_header_timeout": "15s",
			"keep_alive": object{"max_idle_conns_per_host": 256}},
	}
}

// accessActive dit si h est réservé aux membres.
func accessActive(h host.Host) bool { return h.Kind == host.KindProxy && h.Protected() }

// upgradeHandler ne laisse passer qu'une demande de changement de protocole : WebSocket.
// Après une réponse 101, Caddy relaie les octets sans les regarder : par « h2c », une
// cible recevrait des requêtes que ni l'accès ni le pare-feu n'ont vues. Connection est
// réécrit aussi : un visiteur y nommerait les en-têtes d'identité, que Caddy retirerait
// avant la cible. Upgrade l'est, car une seconde valeur suffirait à passer pour WebSocket.
func upgradeHandler() object {
	webSocket := object{"header_regexp": object{"Upgrade": object{"pattern": `(?i)^\s*websocket\s*$`}}}
	return object{"handler": "subroute", "routes": []any{
		object{"handle": []any{object{"handler": "headers", "request": object{"delete": []string{"HTTP2-Settings", "Connection"}}}}},
		object{"match": []any{webSocket}, "handle": []any{object{"handler": "headers",
			"request": object{"set": object{"Connection": []string{"Upgrade"}, "Upgrade": []string{"websocket"}}}}}},
		object{"match": []any{object{"not": []any{webSocket}}}, "handle": []any{object{"handler": "headers",
			"request": object{"delete": []string{"Upgrade"}}}}},
	}}
}

// accessHandlers renvoie les handlers qui réservent h aux membres admis, ou rien si
// le site est public. Le portail est interrogé avant chaque requête : s'il répond
// 2xx, la chaîne continue avec l'identité du membre ; sinon sa réponse va telle
// quelle au visiteur. S'il ne répond pas, Caddy renvoie une erreur 502.
func accessHandlers(h host.Host, o Options) []any {
	if !accessActive(h) {
		return nil
	}
	var identity []any
	for _, name := range identityHeaders {
		// Un en-tête que le portail n'a pas donné n'est pas posé : Caddy laisserait
		// le nom de la variable à sa place.
		value := "{http.reverse_proxy.header." + name + "}"
		identity = append(identity, object{
			"match":  []any{object{"not": []any{object{"vars": object{value: []string{""}}}}}},
			"handle": []any{object{"handler": "headers", "request": object{"set": object{name: []string{value}}}}},
		})
	}
	verify := portalProxy(h, o, portal.RoleVerify, object{
		"X-Forwarded-Method": []string{"{http.request.method}"},
		"X-Forwarded-Uri":    []string{"{http.request.uri}"},
	})
	verify["rewrite"] = object{"method": "GET", "uri": "/verify"} // sans le corps
	verify["handle_response"] = []any{object{
		"match":  object{"status_code": []int{2}},
		"routes": identity,
	}}
	passed := logPassed(h, o, guardAccess)
	// Se connecter n'est un refus ni de l'accès, ni du pare-feu, qui vient après.
	signIn := slices.Clone(passed)
	if wafActive(h) {
		signIn = append(signIn, logPassed(h, o, guardWAF)...)
	}
	chain := []any{
		object{"handler": "subroute", "routes": []any{object{
			"match":  []any{object{"path": []string{host.PortalPath + "*"}}},
			"handle": append(signIn, portalProxy(h, o, portal.RoleSite, nil)), "terminal": true,
		}}},
		object{"handler": "headers", "request": object{"delete": forgedHeaders}},
		verify,
	}
	if chain = append(chain, passed...); logLevel(h, o).Detailed() {
		// L'en-tête vient maintenant du portail, plus du visiteur.
		chain = append(chain, logField(fieldMember, "{http.request.header.Remote-User}"))
	}
	return chain
}
