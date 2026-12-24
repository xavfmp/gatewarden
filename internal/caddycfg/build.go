// Package caddycfg traduit les hôtes et les streams en configuration JSON de Caddy. La
// génération est complète à chaque fois et n'a pas d'effet de bord.
package caddycfg

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"

	"gatewarden/internal/host"
	"gatewarden/internal/stream"
)

// Options sont les réglages qui ne viennent pas des hôtes.
type Options struct {
	AdminSocket string // socket Unix de l'API d'administration
	DataDir     string // les certificats vont dans DataDir/caddy
	ACMEEmail   string
	ACMECA      string // vide : Let's Encrypt
	ACMECARoot  string // racine PEM de ACMECA, pour les tests
	// KeepSessionCookie transmet le cookie de l'interface aux cibles : seulement
	// quand on a choisi de la placer derrière un proxy.
	KeepSessionCookie bool
	DNSAccounts       map[int64]DNSAccount // comptes désignés par les hôtes
	DNSResolvers      []string             // vérification de propagation ; vide : ceux du système
}

// DNSAccount est le fournisseur DNS à configurer pour un compte.
type DNSAccount struct {
	Provider string
	Settings map[string]string // réglages du module ; un fichier y est un chemin
}

// SessionCookie est le nom du cookie de session de l'interface.
const SessionCookie = "gw_session"

// sessionCookieRE désigne ce cookie dans un en-tête Cookie, et lui seul. Les
// cookies ignorent les ports : un site servi sous le même nom que l'interface le
// recevrait sans ce retrait.
const sessionCookieRE = `(^|;)\s*gw_session=[^;]*`

// leftoverRE désigne le séparateur resté en tête quand ce cookie était le
// premier : certains serveurs ignorent tout l'en-tête s'il commence ainsi.
const leftoverRE = `^;\s*`

// object est un objet JSON de la configuration.
type object = map[string]any

// Build renvoie la configuration servant les hôtes et les streams activés.
// Même entrée, même sortie, quel que soit l'ordre.
func Build(hosts []host.Host, streams []stream.Stream, o Options) ([]byte, error) {
	sorted := slices.Clone(hosts)
	slices.SortFunc(sorted, func(a, b host.Host) int { return cmp.Compare(a.ID, b.ID) })

	// Les noms exacts sont routés avant les jokers : sinon « *.a.fr », créé avant
	// « app.a.fr », lui prendrait ses requêtes. D'où deux listes par serveur.
	var secure, plain, secureWild, plainWild []any
	var wildcards []string // jokers ayant un certificat
	var acme, internal []string
	byAccount := map[int64][]string{} // noms validés par DNS-01
	http3 := false
	for _, h := range sorted {
		if !h.Enabled {
			continue
		}
		switch h.TLS {
		case host.TLSACME:
			if h.DNSAccountID != nil {
				byAccount[*h.DNSAccountID] = append(byAccount[*h.DNSAccountID], h.Domains...)
			} else {
				acme = append(acme, h.Domains...)
			}
		case host.TLSInternal:
			internal = append(internal, h.Domains...)
		}
		if h.TLS != host.TLSNone && h.HTTP3 {
			http3 = true
		}
	}
	for _, h := range sorted {
		if !h.Enabled {
			continue
		}
		exact, wild := splitWildcards(h.Domains)
		add := func(exactList, wildList *[]any, chain ...any) {
			if len(exact) > 0 {
				*exactList = append(*exactList, route(exact, chain...))
			}
			if len(wild) > 0 {
				*wildList = append(*wildList, route(wild, chain...))
			}
		}
		if h.TLS == host.TLSNone {
			add(&plain, &plainWild, handler(h, o))
			continue
		}
		wildcards = append(wildcards, wild...)
		var chain []any
		if headers := responseHeaders(h, http3); headers != nil {
			chain = append(chain, headers)
		}
		add(&secure, &secureWild, append(chain, handler(h, o))...)
		if h.ForceHTTPS {
			add(&plain, &plainWild, object{
				"handler": "static_response", "status_code": 308,
				"headers": object{"Location": []string{"https://{http.request.host}{http.request.uri}"}},
			})
		} else {
			add(&plain, &plainWild, handler(h, o))
		}
	}
	secure, plain = append(secure, secureWild...), append(plain, plainWild...)

	protocols := []string{"h1", "h2"}
	if http3 {
		protocols = append(protocols, "h3")
	}
	// Tout nom non déclaré reçoit 404.
	notFound := object{"handle": []any{object{"handler": "static_response", "status_code": 404}}}

	tlsApp := object{}
	var policies, wildPolicies []any
	// policy ajoute la politique d'émission des subjects, les jokers à part :
	// la première politique qui couvre un nom l'emporte.
	policy := func(subjects []string, issuer object) {
		exact, wild := splitWildcards(subjects)
		if len(exact) > 0 {
			policies = append(policies, object{"subjects": exact, "issuers": []any{issuer}})
		}
		if len(wild) > 0 {
			wildPolicies = append(wildPolicies, object{"subjects": wild, "issuers": []any{issuer}})
		}
	}
	acmeIssuer := func() object {
		issuer := object{"module": "acme"}
		if o.ACMEEmail != "" {
			issuer["email"] = o.ACMEEmail
		}
		if o.ACMECA != "" {
			issuer["ca"] = o.ACMECA
		}
		if o.ACMECARoot != "" {
			issuer["trusted_roots_pem_files"] = []string{o.ACMECARoot}
		}
		return issuer
	}
	if len(acme) > 0 {
		policy(acme, acmeIssuer())
	}
	var named []string // noms validés par DNS-01
	for _, id := range slices.Sorted(maps.Keys(byAccount)) {
		account, ok := o.DNSAccounts[id]
		if !ok {
			return nil, fmt.Errorf("compte DNS %d inconnu", id)
		}
		provider := object{"name": account.Provider}
		for key, value := range account.Settings {
			provider[key] = value
		}
		dns := object{"provider": provider}
		if len(o.DNSResolvers) > 0 {
			dns["resolvers"] = o.DNSResolvers
		}
		issuer := acmeIssuer()
		issuer["challenges"] = object{"dns": dns}
		policy(byAccount[id], issuer)
		named = append(named, byAccount[id]...)
	}
	if len(internal) > 0 {
		policy(internal, object{"module": "internal"})
	}
	// Caddy ne demande pas de certificat pour un nom couvert par un joker : on
	// l'exige, pour que ce nom ait celui que son hôte a choisi.
	if automate := covered(slices.Concat(acme, named, internal), wildcards); len(automate) > 0 {
		tlsApp["certificates"] = object{"automate": automate}
	}
	if policies = append(policies, wildPolicies...); policies != nil {
		tlsApp["automation"] = object{"policies": policies}
	}

	apps := object{
		"pki": object{"certificate_authorities": object{"local": object{"install_trust": false}}},
		"tls": tlsApp,
		"http": object{"servers": object{
			"https": object{
				"listen":                  []string{":443"},
				"protocols":               protocols,
				"automatic_https":         object{"disable_redirects": true},
				"tls_connection_policies": []any{object{"protocol_min": "tls1.2"}},
				"routes":                  append(secure, notFound),
			},
			"http": object{
				"listen": []string{":80"},
				"routes": append(plain, notFound),
			},
		}},
	}
	if servers := streamServers(streams); len(servers) > 0 {
		apps["layer4"] = object{"servers": servers}
	}
	return json.Marshal(object{
		// persist false : la configuration contient les secrets DNS, Caddy ne
		// doit pas la recopier sur disque.
		"admin":   object{"listen": "unix/" + o.AdminSocket, "config": object{"persist": false}},
		"storage": object{"module": "file_system", "root": o.DataDir + "/caddy"},
		"apps":    apps,
	})
}

// streamServers renvoie un serveur layer4 par stream activé. La base garantit
// qu'un port n'a qu'un stream par protocole : Caddy, lui, ne le vérifie pas.
func streamServers(streams []stream.Stream) object {
	servers := object{}
	for _, s := range streams {
		if !s.Enabled {
			continue
		}
		target := s.Protocol + "/" + net.JoinHostPort(s.TargetHost, strconv.Itoa(s.TargetPort))
		servers[fmt.Sprintf("%s-%d", s.Protocol, s.ListenPort)] = object{
			"listen": []string{fmt.Sprintf("%s/:%d", s.Protocol, s.ListenPort)},
			"routes": []any{object{"handle": []any{object{
				"handler": "proxy", "upstreams": []any{object{"dial": []string{target}}},
			}}}},
		}
	}
	return servers
}

// splitWildcards sépare les noms exacts des jokers « *. ».
func splitWildcards(domains []string) (exact, wild []string) {
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") {
			wild = append(wild, d)
		} else {
			exact = append(exact, d)
		}
	}
	return exact, wild
}

// covered renvoie les noms exacts de domains qu'un des jokers couvre. Un joker
// ne vaut que pour une seule étiquette.
func covered(domains, wildcards []string) []string {
	var out []string
	exact, _ := splitWildcards(domains)
	for _, d := range exact {
		if _, parent, ok := strings.Cut(d, "."); ok && slices.Contains(wildcards, "*."+parent) {
			out = append(out, d)
		}
	}
	return out
}

// route applique chain aux requêtes destinées à l'un des domaines.
func route(domains []string, chain ...any) object {
	return object{"match": []any{object{"host": domains}}, "handle": chain, "terminal": true}
}

// responseHeaders renvoie le handler qui ajuste les en-têtes HTTPS de h, ou nil.
func responseHeaders(h host.Host, serverHasHTTP3 bool) any {
	// deferred : appliqué à l'écriture de la réponse, après la cible.
	response := object{"deferred": true}
	if h.HSTS {
		response["set"] = object{"Strict-Transport-Security": []string{"max-age=31536000"}}
	}
	// HTTP/3 se règle par serveur : pour un hôte qui n'en veut pas, on retire
	// l'annonce.
	if serverHasHTTP3 && !h.HTTP3 {
		response["delete"] = []string{"Alt-Svc"}
	}
	if len(response) == 1 {
		return nil
	}
	return object{"handler": "headers", "response": response}
}

// handler renvoie ce que h fait d'une requête, selon sa variante.
func handler(h host.Host, o Options) object {
	switch h.Kind {
	case host.KindRedirect:
		location := h.RedirectURL
		if h.KeepPath {
			// L'URI demandée commence par / ; elle est transmise sans décodage.
			location = strings.TrimSuffix(location, "/") + "{http.request.uri}"
		}
		return object{"handler": "static_response", "status_code": h.RedirectCode,
			"headers": object{"Location": []string{location}}}
	case host.KindNotFound:
		return object{"handler": "static_response", "status_code": 404}
	default:
		return proxy(h, o)
	}
}

// proxy renvoie le handler qui relaie vers la cible de h.
func proxy(h host.Host, o Options) object {
	transport := object{
		"protocol": "http",
		// 32 par défaut : sous charge, les ports vers la cible s'épuisent (502).
		"keep_alive": object{"max_idle_conns_per_host": 256},
	}
	if h.Scheme == "https" {
		tls := object{}
		if h.SkipTargetVerify {
			tls["insecure_skip_verify"] = true
		}
		transport["tls"] = tls
	}
	// La cible voit le nom demandé, en HTTPS aussi (Caddy le remplacerait par
	// l'adresse de la cible).
	request := object{"set": object{"Host": []string{"{http.request.hostport}"}}}
	if !o.KeepSessionCookie {
		request["replace"] = object{"Cookie": []any{
			object{"search_regexp": sessionCookieRE, "replace": ""},
			object{"search_regexp": leftoverRE, "replace": ""},
		}}
	}
	return object{
		"handler":   "reverse_proxy",
		"headers":   object{"request": request},
		"upstreams": []any{object{"dial": net.JoinHostPort(h.TargetHost, strconv.Itoa(h.TargetPort))}},
		"transport": transport,
		// Les WebSocket survivent 24 h à un changement de configuration.
		"stream_close_delay": "24h",
	}
}
