package caddycfg

import (
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"gatewarden/internal/host"
)

// Numéros des règles de Gatewarden, hors des plages de Coraza (200000) et de
// l'OWASP Core Rule Set (900000 et plus). Le paquet waf les lit dans le journal.
const (
	ruleBodySize = 1001 // corps trop gros, vu à l'analyse
	ruleReadSize = 1002 // corps trop gros, vu à la lecture : aucune règle n'a encore tourné
	ruleSite     = 1003 // donne le site et le type de contenu d'une requête refusée, ou qui l'aurait été
)

// maxArguments est le nombre de valeurs acceptées dans un JSON ou un formulaire.
// Coraza n'en accepte que 1000 par défaut, trop peu pour un tableau JSON courant.
// Chacune coûte 75 µs : 5000 valeurs prennent autant de temps qu'un texte de 1 Mio.
const maxArguments = 5000

// wafHandler renvoie le handler du pare-feu applicatif, qui doit être actif. Les
// directives ne contiennent rien de propre à un site : Coraza ne garde qu'une
// instance pour tous les sites réglés de la même façon.
func wafHandler(s host.Security) object {
	bodyLimit := s.WAFBodyMiB << 20
	lines := []string{
		// Avant tout le reste, et jusque dans la lecture : Coraza met en mémoire
		// plusieurs fois la taille d'un corps. Seuls les fichiers d'un formulaire
		// multipart vont sur disque et ont droit au grand plafond ; caddy/wasi limite
		// les autres champs à gw_body_limit.
		fmt.Sprintf(`SecAction "id:1005,phase:1,pass,t:none,nolog,ctl:requestBodyLimit=%d,setvar:tx.gw_body_limit=%d"`, bodyLimit+1, bodyLimit),
		`SecRule &REQUEST_HEADERS:Content-Type "@eq 1" "id:1006,phase:1,pass,t:none,nolog,chain"`,
		fmt.Sprintf(`SecRule REQUEST_HEADERS:Content-Type "@beginsWith multipart/form-data" "t:none,t:lowercase,ctl:requestBodyLimit=%d"`, s.WAFFileMiB<<20),
	}
	if s.WAFBinary {
		// Lu comme un formulaire, un fichier quelconque ressemble à une attaque. CRS
		// n'attend pas ces types (920420) et sa liste n'accepte pas de joker.
		lines = append(lines,
			`SecRule &REQUEST_HEADERS:Content-Type "@eq 1" "id:1007,phase:1,pass,t:none,nolog,chain"`,
			`SecRule REQUEST_HEADERS:Content-Type "@rx ^(?:application/octet-stream|(?:image|video|audio)/[a-z0-9.+-]+)\s*(?:;|$)" "t:none,t:lowercase,ctl:requestBodyAccess=Off,ctl:ruleRemoveById=920420"`)
	}
	// CRS interdit l'en-tête Expect, dont des valeurs trafiquées trompent certains
	// serveurs. La valeur normale annonce seulement un gros corps : caméras et curl
	// l'envoient.
	lines = append(lines,
		`SecRule &REQUEST_HEADERS:Expect "@eq 1" "id:1008,phase:1,pass,t:none,nolog,chain"`,
		`SecRule REQUEST_HEADERS:Expect "@streq 100-continue" "t:none,t:lowercase,ctl:ruleRemoveTargetById=920450;REQUEST_HEADERS_NAMES:expect"`)
	lines = append(lines,
		// Un corps coupé est illisible : inutile de le dire aussi.
		fmt.Sprintf(`SecRule INBOUND_DATA_ERROR "@eq 1" "id:%d,phase:2,deny,status:413,t:none,log,msg:'Request body too large',ctl:ruleRemoveById=200002-200003,setvar:tx.gw_hit=1"`, ruleBodySize),
		"Include @coraza.conf-recommended",
		"Include @crs-setup.conf.example",
		// Refuse dès les en-têtes quand ils suffisent, sans attendre le corps.
		`SecAction "id:900120,phase:1,pass,t:none,nolog,setvar:tx.early_blocking=1"`,
	)
	// Les listes de CRS s'écrivent entre barres ; sans elles, tout est refusé.
	if s.WAFMethods {
		lines = append(lines, `SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT| |PATCH| |DELETE|'"`)
	}
	// Les navigateurs annoncent en texte brut ce qu'envoie sendBeacon, surtout des mesures
	// d'audience. La variable est celle que CRS prévoit pour compléter sa liste de types ;
	// le corps reste analysé.
	lines = append(lines,
		`SecAction "id:1009,phase:1,pass,t:none,nolog,setvar:'tx.plugin_allowed_request_content_type_1=|text/plain|'"`,
		"Include @owasp_crs/*.conf")
	// Les règles de base de Coraza (corps illisible, trop de paramètres…) refusent
	// sans compter de points : on note leur passage. Les autres numéros de cette
	// plage ne sont pas des refus, ou font double emploi avec CRS (200010).
	for _, ids := range []string{"200002-200005", "200007-200009", "200011", "200013"} {
		lines = append(lines, fmt.Sprintf(`SecRuleUpdateActionById %s "setvar:tx.gw_hit=1"`, ids))
	}
	for _, id := range s.WAFExclusions {
		lines = append(lines, fmt.Sprintf("SecRuleRemoveById %d", id))
	}
	mode := "DetectionOnly"
	if s.WAF == host.WAFBlock {
		mode = "On"
	}
	lines = append(lines,
		// Refusé à la lecture, un corps trop gros n'a pas passé la règle 1001.
		fmt.Sprintf(`SecRule INBOUND_DATA_ERROR "@eq 1" "id:%d,phase:5,pass,t:none,log,msg:'Request body too large',setvar:tx.gw_hit=1"`, ruleReadSize),
		// En observation, Coraza ne dit pas quel site est concerné.
		`SecRule TX:DETECTION_INBOUND_ANOMALY_SCORE "@ge %{tx.inbound_anomaly_score_threshold}" "id:1004,phase:5,pass,t:none,nolog,setvar:tx.gw_hit=1"`,
		fmt.Sprintf(`SecRule TX:GW_HIT "@eq 1" "id:%d,phase:5,pass,t:none,log,msg:'Gatewarden site',logdata:'%%{REQUEST_HEADERS.Host} %%{REQUEST_HEADERS.Content-Type}'"`, ruleSite),
		"SecRuleEngine "+mode,
		// Analyser une réponse la retiendrait jusqu'à sa fin.
		"SecResponseBodyAccess Off",
		"SecAuditEngine Off",
		// Au-delà, la requête est refusée ; en observation, seul le début est analysé.
		fmt.Sprintf("SecRequestBodyLimit %d", s.WAFFileMiB<<20),
		// Le disque ne sert qu'aux envois de fichiers : plein, il ne gêne qu'eux.
		fmt.Sprintf("SecRequestBodyInMemoryLimit %d", bodyLimit+1),
		fmt.Sprintf("SecArgumentsLimit %d", maxArguments),
		"SecRequestBodyLimitAction Reject",
	)
	return object{"handler": "waf", "load_owasp_crs": true, "directives": strings.Join(lines, "\n")}
}

// diskReserve est la place, en octets, que les envois en cours d'analyse laissent libre
// pour la base et les certificats ; réglable par les tests. Elle dépasse celle du journal
// des requêtes (512 Mio) : des envois ne suffisent pas à l'arrêter.
var diskReserve uint64 = 1 << 30

// diskGuard renvoie le handler (voir caddy/disk) qui précède celui du pare-feu.
func diskGuard() object { return object{"handler": "gatewarden_disk", "reserve": diskReserve} }

// exemptPath reconnaît une requête sous un des chemins paths, telle que le visiteur l'a
// écrite : même règle que le portail pour les chemins ouverts (voir portal.exempt). « /api/ »
// vaut aussi pour « /api » ; une adresse ambiguë n'est jamais reconnue.
func exemptPath(paths []string) object {
	quote := func(list []string, cut string) string {
		quoted := make([]string, len(list))
		for i, s := range list {
			quoted[i] = regexp.QuoteMeta(strings.TrimSuffix(s, cut))
		}
		return strings.Join(quoted, "|")
	}
	uri := func(pattern string) object {
		return object{"vars_regexp": object{"{http.request.uri}": object{"pattern": pattern}}}
	}
	match := uri(`^(?:` + quote(paths, "/") + `)(?:[/?]|$)`)
	match["not"] = []any{uri(`(?i)^[^?]*(?:` + quote(host.AmbiguousPath, "") + `|/\.(?:\?|$))`)}
	return match
}

// wafActive dit si h passe par le pare-feu applicatif.
func wafActive(h host.Host) bool {
	return h.Kind == host.KindProxy && (h.WAF == host.WAFObserve || h.WAF == host.WAFBlock)
}

// blockedPage est la page d'un visiteur refusé par le WAF. Elle est servie à l'adresse du
// site : ni script, ni autre fichier. Caddy y remplace {http.error.id}.
//
//go:embed blocked.html
var blockedPage string

// errorRoutes renvoie ce que Caddy fait quand il répond lui-même à la place du site :
// noter la cause dans la ligne de la requête, et montrer la page de refus du WAF. Sans
// elle, le visiteur verrait une page vide ; sa référence est celle du journal et de
// l'interface. Les autres erreurs gardent la réponse de Caddy, et leur ligne dans le
// journal : sans la dernière route, Caddy les croirait traitées et ne dirait plus rien
// d'une cible en panne, sur aucun site.
func errorRoutes(hosts []host.Host, o Options) any {
	var routes []any
	if o.RequestLog {
		routes = append(routes, object{"handle": []any{logField(fieldCause, "{http.error.message}")}})
	}
	if slices.ContainsFunc(hosts, func(h host.Host) bool { return h.Enabled && wafActive(h) }) {
		blocked := object{"expression": "{http.error.message}.startsWith('interruption triggered by rule')"}
		answer := func(match object, contentType, body string) object {
			return object{"terminal": true, "match": []any{match}, "handle": []any{object{
				"handler": "static_response", "status_code": "{http.error.status_code}", "body": body,
				"headers": object{"Content-Type": []string{contentType + "; charset=utf-8"}, "Cache-Control": []string{"no-store"}, "Vary": []string{"Accept"},
					"X-Content-Type-Options": []string{"nosniff"}, "Content-Security-Policy": []string{"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'"}},
			}}}
		}
		// Un navigateur qui ouvre une page demande du HTML. Applications, API et scripts
		// d'une page ont le texte seul.
		routes = append(routes,
			answer(object{"expression": blocked["expression"], "header": object{"Accept": []string{"*text/html*"}}}, "text/html", blockedPage),
			answer(blocked, "text/plain", "Requête bloquée par le pare-feu. Référence : {http.error.id}\nRequest blocked by the firewall. Reference: {http.error.id}\n"))
	}
	if routes == nil {
		return nil
	}
	return object{"routes": append(routes,
		object{"handle": []any{object{"handler": "error", "error": "{http.error.message}", "status_code": "{http.error.status_code}"}}})}
}
