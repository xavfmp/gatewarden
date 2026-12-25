package caddycfg

import (
	"cmp"
	"slices"
	"strings"

	"gatewarden/internal/host"
)

// RequestLogger nomme, dans les lignes de Caddy, le journal des requêtes : une ligne
// JSON par requête, sur la sortie standard.
const RequestLogger = "http.log.access." + requestLogger

// Journaux de Caddy. Un site en LogOff protégé par CrowdSec n'a que le dernier.
const (
	requestLogger      = "requests"
	accessLogger       = "gatewarden"      // lu par CrowdSec
	accessLoggerSingle = "gatewarden-only" // de même
)

// Champs ajoutés à la ligne d'une requête. Les trois derniers n'y sont que si la
// requête a franchi la protection : on sait ainsi laquelle l'a refusée.
const (
	fieldSite           = "gw_site"    // premier domaine de l'hôte ; absent : nom inconnu
	fieldLog            = "gw_log"     // niveau de journalisation
	fieldGuards         = "gw_guards"  // protections actives, dans l'ordre, entre virgules
	fieldAgent          = "gw_agent"   // navigateur
	fieldReferer        = "gw_referer" // page d'origine
	fieldMember         = "gw_member"  // membre reconnu par le portail
	fieldWAF            = "gw_waf"     // référence donnée par le WAF
	fieldCause          = "gw_cause"   // erreur de Caddy, quand il répond lui-même
	fieldPassed         = "gw_passed_"
	guardCrowdSec       = "crowdsec"
	guardAccess         = "access"
	guardWAF            = "waf"
	fieldPassedCrowdSec = fieldPassed + guardCrowdSec
	fieldPassedAccess   = fieldPassed + guardAccess
	fieldPassedWAF      = fieldPassed + guardWAF
)

// addedFields sont tous ces champs.
var addedFields = []string{fieldSite, fieldLog, fieldGuards, fieldAgent, fieldReferer, fieldMember, fieldWAF, fieldCause,
	fieldPassedCrowdSec, fieldPassedAccess, fieldPassedWAF}

// logLevel renvoie le niveau de journalisation de h ; LogOff sans journal des requêtes.
func logLevel(h host.Host, o Options) host.LogLevel {
	if !o.RequestLog {
		return host.LogOff
	}
	return cmp.Or(h.Log, host.LogFull)
}

// logField ajoute un champ à la ligne de la requête, aussitôt : attendre la fin de la
// chaîne le perdrait quand la réponse est interrompue, et un site en statistiques
// serait pris pour un nom inconnu, donc détaillé.
func logField(key, value string) object {
	return object{"handler": "log_append", "key": key, "value": value, "early": true}
}

// logFieldLate fait de même une fois la chaîne finie, pour une valeur que la suite
// de la chaîne donne.
func logFieldLate(key, value string) object {
	return object{"handler": "log_append", "key": key, "value": value}
}

// logHead renvoie les handlers à placer en tête de la chaîne de h. Avec guarded,
// les protections de h sont dans la suite de la chaîne.
func logHead(h host.Host, o Options, guarded bool) []any {
	if !o.RequestLog {
		return nil
	}
	level := logLevel(h, o)
	if level == host.LogOff {
		if crowdsecActive(h, o) {
			return nil // le journal de CrowdSec, lui, continue
		}
		// skip_hosts ne suffit pas sous un joker journalisé.
		return []any{object{"handler": "vars", "log_skip": true}}
	}
	chain := []any{logField(fieldSite, h.Domains[0]), logField(fieldLog, string(level))}
	if level.Detailed() {
		chain = append(chain, logField(fieldAgent, "{http.request.header.User-Agent}"), logField(fieldReferer, "{http.request.header.Referer}"))
	}
	var guards []string
	if crowdsecActive(h, o) {
		guards = append(guards, guardCrowdSec)
	}
	if accessActive(h) {
		guards = append(guards, guardAccess)
	}
	if wafActive(h) {
		guards = append(guards, guardWAF)
	}
	if guarded && guards != nil {
		chain = append(chain, logField(fieldGuards, strings.Join(guards, ",")))
	}
	return chain
}

// logPassed renvoie le handler qui note que la protection guard est franchie, ou
// rien si h n'est pas journalisé.
func logPassed(h host.Host, o Options, guard string) []any {
	if logLevel(h, o) == host.LogOff {
		return nil
	}
	return []any{logField(fieldPassed+guard, "1")}
}

// accessLogs renvoie la journalisation des requêtes : le réglage des serveurs, puis
// celui des journaux. nil si rien n'est journalisé. Il y a deux journaux : celui des
// requêtes, sur la sortie standard, et celui que lit CrowdSec, dans un fichier, pour
// les seuls hôtes qui passent par lui.
func accessLogs(hosts []host.Host, o Options) (server, logging any) {
	names := object{}
	var skipped []string
	crowdsec := false
	for _, h := range hosts {
		if !h.Enabled {
			// Ses visiteurs demandent un nom désormais inconnu, qui serait détaillé.
			if o.RequestLog && !logLevel(h, o).Detailed() {
				for _, d := range h.Domains {
					if !underWildcard(d, hosts) {
						skipped = append(skipped, d)
					}
				}
			}
			continue
		}
		var loggers []string
		logged, watched := logLevel(h, o) != host.LogOff, crowdsecActive(h, o)
		crowdsec = crowdsec || watched
		switch {
		case logged && watched:
			loggers = []string{requestLogger, accessLogger}
		case logged:
			loggers = []string{requestLogger}
		case watched && o.RequestLog:
			loggers = []string{accessLoggerSingle}
		case watched:
			loggers = []string{accessLogger}
		case o.RequestLog:
			skipped = append(skipped, h.Domains...)
			continue
		default:
			continue
		}
		for _, d := range h.Domains {
			names[d] = loggers
		}
	}
	if len(names) == 0 && !o.RequestLog {
		return nil, nil
	}
	settings := object{}
	if len(names) > 0 {
		settings["logger_names"] = names
	}
	logs := object{}
	var excluded []string // ce que le journal général ne répète pas
	if crowdsec {
		source := []string{"http.log.access." + accessLogger}
		encoder := object{"format": "json"}
		if o.RequestLog {
			source = append(source, "http.log.access."+accessLoggerSingle)
			encoder = filtered(addedFields)
		}
		excluded = append(excluded, source...)
		logs[accessLogger] = object{
			"include": source,
			"encoder": encoder,
			// Trois fichiers de 10 Mio : CrowdSec lit au fil de l'eau.
			"writer": object{"output": "file", "filename": o.CrowdSec.LogFile, "mode": "0640", "roll_size_mb": 10, "roll_keep": 2},
		}
	}
	if o.RequestLog {
		// Un nom inconnu est journalisé aussi, sans site.
		settings["default_logger_name"] = requestLogger
		if skipped != nil {
			settings["skip_hosts"] = skipped
		}
		logs[requestLogger] = object{
			"include": []string{RequestLogger},
			"encoder": filtered([]string{"request>headers", "request>tls", "resp_headers"}),
			"writer":  object{"output": "stdout"},
		}
		// Une erreur est écrite une fois par journal du site : une seule suffit.
		excluded = append(excluded, RequestLogger, "http.log.error."+accessLogger)
	} else {
		settings["skip_unmapped_hosts"] = true
	}
	logs["default"] = object{"exclude": excluded}
	return settings, object{"logs": logs}
}

// underWildcard dit si un joker actif de hosts sert domain : son niveau s'applique.
func underWildcard(domain string, hosts []host.Host) bool {
	_, parent, _ := strings.Cut(domain, ".")
	for _, h := range hosts {
		if h.Enabled && slices.Contains(h.Domains, "*."+parent) {
			return true
		}
	}
	return false
}

// filtered écrit du JSON sans les champs donnés.
func filtered(fields []string) object {
	removed := object{}
	for _, f := range fields {
		removed[f] = object{"filter": "delete"}
	}
	return object{"format": "filter", "wrap": object{"format": "json"}, "fields": removed}
}
