package caddycfg

import (
	"fmt"
	"slices"
	"strings"

	"gatewarden/internal/host"
)

// Numéros des règles de Gatewarden, hors des plages de Coraza (200000) et de
// l'OWASP Core Rule Set (900000 et plus). Le paquet waf les lit dans le journal.
const (
	ruleBodySize = 1001 // paramètres trop gros : JSON, formulaire, champs multipart
	ruleRawSize  = 1002 // corps sans paramètres trop gros : XML, texte
	ruleSite     = 1003 // donne le site d'une requête refusée, ou qui l'aurait été
)

// wafHandler renvoie le handler du pare-feu applicatif, qui doit être actif. Les
// directives ne contiennent rien de propre à un site : Coraza ne garde qu'une
// instance pour tous les sites réglés de la même façon.
func wafHandler(s host.Security) object {
	bodyLimit := s.WAFBodyMiB << 20
	lines := []string{
		"Include @coraza.conf-recommended",
		"Include @crs-setup.conf.example",
		// Refuse dès les en-têtes quand ils suffisent, sans attendre le corps.
		`SecAction "id:900120,phase:1,pass,t:none,nolog,setvar:tx.early_blocking=1"`,
	}
	// Les listes de CRS s'écrivent entre barres ; sans elles, tout est refusé.
	if s.WAFMethods {
		lines = append(lines, `SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT| |PATCH| |DELETE|'"`)
	}
	if s.WAFBinary {
		// La liste par défaut de CRS, complétée.
		lines = append(lines, `SecAction "id:900220,phase:1,pass,t:none,nolog,setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/octet-stream|'"`)
	}
	lines = append(lines,
		// Placées avant CRS, pour refuser sans exécuter ses règles : analyser un
		// gros corps coûte environ 0,35 s par Mio. Les fichiers ne comptent pas.
		fmt.Sprintf(`SecRule ARGS_COMBINED_SIZE "@gt %d" "id:%d,phase:2,deny,status:413,log,msg:'Request body too large',setvar:tx.gw_hit=1"`, bodyLimit, ruleBodySize),
		fmt.Sprintf(`SecRule REQUEST_HEADERS:Content-Type "!@beginsWith multipart/form-data" "id:%d,phase:2,deny,status:413,log,msg:'Request body too large',chain"`, ruleRawSize),
		fmt.Sprintf(`SecRule REQUEST_BODY_LENGTH "@gt %d" "setvar:tx.gw_hit=1"`, bodyLimit),
		"Include @owasp_crs/*.conf",
	)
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
		// En observation, Coraza ne dit pas quel site est concerné.
		`SecRule TX:DETECTION_INBOUND_ANOMALY_SCORE "@ge %{tx.inbound_anomaly_score_threshold}" "id:1004,phase:5,pass,t:none,nolog,setvar:tx.gw_hit=1"`,
		fmt.Sprintf(`SecRule TX:GW_HIT "@eq 1" "id:%d,phase:5,pass,t:none,log,msg:'Gatewarden site',logdata:'%%{REQUEST_HEADERS.Host}'"`, ruleSite),
		"SecRuleEngine "+mode,
		// Analyser une réponse la retiendrait jusqu'à sa fin.
		"SecResponseBodyAccess Off",
		"SecAuditEngine Off",
		// Au-delà, la requête est refusée ; en observation, seul le début est analysé.
		fmt.Sprintf("SecRequestBodyLimit %d", s.WAFFileMiB<<20),
		"SecRequestBodyLimitAction Reject",
	)
	return object{"handler": "waf", "load_owasp_crs": true, "directives": strings.Join(lines, "\n")}
}

// wafActive dit si h passe par le pare-feu applicatif.
func wafActive(h host.Host) bool {
	return h.Kind == host.KindProxy && (h.WAF == host.WAFObserve || h.WAF == host.WAFBlock)
}

// blockPage répond aux requêtes refusées par le WAF : sans elle, le visiteur
// verrait une page vide. La référence est celle du journal et de l'interface. Les
// autres erreurs gardent la réponse de Caddy.
func blockPage(hosts []host.Host) any {
	if !slices.ContainsFunc(hosts, func(h host.Host) bool { return h.Enabled && wafActive(h) }) {
		return nil
	}
	return object{"routes": []any{object{
		"match": []any{object{"expression": "{http.error.message}.startsWith('interruption triggered by rule')"}},
		"handle": []any{object{
			"handler": "static_response", "status_code": "{http.error.status_code}",
			"headers": object{"Content-Type": []string{"text/plain; charset=utf-8"}, "Cache-Control": []string{"no-store"}},
			"body":    "Requête bloquée par le pare-feu. Référence : {http.error.id}\nRequest blocked by the firewall. Reference: {http.error.id}\n",
		}},
	}}}
}
