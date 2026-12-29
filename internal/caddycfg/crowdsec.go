package caddycfg

import "gatewarden/internal/host"

// CrowdSec dit où trouver CrowdSec, et où écrire le journal d'accès qu'il lit.
type CrowdSec struct{ URL, Key, LogFile string }

// crowdsecActive dit si h refuse les adresses bannies.
func crowdsecActive(h host.Host, o Options) bool {
	return o.CrowdSec != nil && (h.Kind == host.KindProxy || h.Kind == host.KindPortal) && h.CrowdSec
}

// crowdsecApp règle la liaison avec CrowdSec. En panne, le trafic passe.
func crowdsecApp(c CrowdSec) object {
	return object{
		"api_url": c.URL, "api_key": c.Key,
		// La liste des bannissements est tenue en mémoire et relue à cet intervalle.
		"enable_streaming": true, "ticker_interval": "15s",
	}
}

// crowdsecHandler refuse les adresses bannies, sauf celles que l'administrateur a
// autorisées : elles passent aussitôt, sans attendre la fin de leur bannissement.
func crowdsecHandler(o Options) object {
	check := object{"handler": "crowdsec"}
	if len(o.Allowed) == 0 {
		return check
	}
	return when([]any{object{"not": []any{fromAllowed(o)}}}, check)
}

// unwatched renvoie le handler qui tait à CrowdSec les requêtes des adresses autorisées et
// celles des chemins ignorés de h, ou rien. Elles ne sont pas écrites dans le journal qu'il
// lit, réussies ou non ; le journal des requêtes les garde.
func unwatched(h host.Host, o Options) []any {
	if !crowdsecActive(h, o) {
		return nil
	}
	var match []any // l'un ou l'autre
	if len(o.Allowed) > 0 {
		match = append(match, fromAllowed(o))
	}
	if h.Kind == host.KindProxy && len(h.CrowdSecPaths) > 0 {
		match = append(match, exemptPath(h.CrowdSecPaths))
	}
	if match == nil {
		return nil
	}
	// Remplace, pour cette requête, les journaux du site (voir accessLogs).
	quiet := object{"handler": "vars", "access_logger_names": []string{requestLogger}}
	if logLevel(h, o) == host.LogOff {
		quiet = object{"handler": "vars", "log_skip": true} // il n'en reste aucun
	}
	return []any{when(match, quiet)}
}

// fromAllowed reconnaît une adresse autorisée. C'est l'adresse que CrowdSec contrôle, et
// celle du journal qu'il lit.
func fromAllowed(o Options) object { return object{"client_ip": object{"ranges": o.Allowed}} }

// when n'exécute handle que pour les requêtes qu'une des conditions match reconnaît.
func when(match []any, handle ...any) object {
	return object{"handler": "subroute", "routes": []any{object{"match": match, "handle": handle}}}
}
