// Package caddycfg traduit les hôtes en configuration JSON de Caddy. La
// génération est complète à chaque fois et n'a pas d'effet de bord.
package caddycfg

import (
	"cmp"
	"encoding/json"
	"net"
	"slices"
	"strconv"

	"gatewarden/internal/host"
)

// Options sont les réglages qui ne viennent pas des hôtes.
type Options struct {
	AdminSocket string // socket Unix de l'API d'administration
	DataDir     string // les certificats vont dans DataDir/caddy
	ACMEEmail   string
	ACMECA      string // vide : Let's Encrypt
	ACMECARoot  string // racine PEM de ACMECA, pour les tests
}

// object est un objet JSON de la configuration.
type object = map[string]any

// Build renvoie la configuration servant les hôtes activés. Même entrée, même
// sortie, quel que soit l'ordre des hôtes.
func Build(hosts []host.ProxyHost, o Options) ([]byte, error) {
	sorted := slices.Clone(hosts)
	slices.SortFunc(sorted, func(a, b host.ProxyHost) int { return cmp.Compare(a.ID, b.ID) })

	var secure, plain []any
	var acme, internal []string
	http3 := false
	for _, h := range sorted {
		if !h.Enabled {
			continue
		}
		switch h.TLS {
		case host.TLSACME:
			acme = append(acme, h.Domains...)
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
		if h.TLS == host.TLSNone {
			plain = append(plain, route(h.Domains, proxy(h)))
			continue
		}
		var chain []any
		if headers := responseHeaders(h, http3); headers != nil {
			chain = append(chain, headers)
		}
		secure = append(secure, route(h.Domains, append(chain, proxy(h))...))
		if h.ForceHTTPS {
			plain = append(plain, route(h.Domains, object{
				"handler": "static_response", "status_code": 308,
				"headers": object{"Location": []string{"https://{http.request.host}{http.request.uri}"}},
			}))
		} else {
			plain = append(plain, route(h.Domains, proxy(h)))
		}
	}

	protocols := []string{"h1", "h2"}
	if http3 {
		protocols = append(protocols, "h3")
	}
	// Tout nom non déclaré reçoit 404.
	notFound := object{"handle": []any{object{"handler": "static_response", "status_code": 404}}}

	tlsApp := object{}
	var policies []any
	if len(acme) > 0 {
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
		policies = append(policies, object{"subjects": acme, "issuers": []any{issuer}})
	}
	if len(internal) > 0 {
		policies = append(policies, object{"subjects": internal, "issuers": []any{object{"module": "internal"}}})
	}
	if policies != nil {
		tlsApp["automation"] = object{"policies": policies}
	}

	return json.Marshal(object{
		"admin":   object{"listen": "unix/" + o.AdminSocket},
		"storage": object{"module": "file_system", "root": o.DataDir + "/caddy"},
		"apps": object{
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
		},
	})
}

// route applique chain aux requêtes destinées à l'un des domaines.
func route(domains []string, chain ...any) object {
	return object{"match": []any{object{"host": domains}}, "handle": chain, "terminal": true}
}

// responseHeaders renvoie le handler qui ajuste les en-têtes HTTPS de h, ou nil.
func responseHeaders(h host.ProxyHost, serverHasHTTP3 bool) any {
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

// proxy renvoie le handler qui relaie vers la cible de h.
func proxy(h host.ProxyHost) object {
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
	return object{
		"handler":   "reverse_proxy",
		"upstreams": []any{object{"dial": net.JoinHostPort(h.TargetHost, strconv.Itoa(h.TargetPort))}},
		"transport": transport,
		// Les WebSocket survivent 24 h à un changement de configuration.
		"stream_close_delay": "24h",
	}
}
