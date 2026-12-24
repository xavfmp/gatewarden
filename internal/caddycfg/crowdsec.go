package caddycfg

import (
	"slices"

	"gatewarden/internal/host"
)

// CrowdSec dit où trouver CrowdSec, et où écrire le journal d'accès qu'il lit.
type CrowdSec struct{ URL, Key, LogFile string }

// accessLogger nomme le journal d'accès dans la configuration de Caddy.
const accessLogger = "gatewarden"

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

// accessLogs renvoie la journalisation des hôtes qui passent par CrowdSec : le
// réglage des serveurs, puis celui des journaux. nil si aucun n'est concerné. Les
// autres hôtes ne sont pas journalisés.
func accessLogs(hosts []host.Host, o Options) (server, logging any) {
	names := object{}
	for _, h := range hosts {
		if h.Enabled && crowdsecActive(h, o) {
			for _, d := range h.Domains {
				names[d] = []string{accessLogger}
			}
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	source := []string{"http.log.access." + accessLogger}
	return object{"logger_names": names, "skip_unmapped_hosts": true}, object{"logs": object{
		"default": object{"exclude": slices.Clone(source)},
		accessLogger: object{
			"include": source,
			"encoder": object{"format": "json"},
			// Trois fichiers de 10 Mio : CrowdSec lit au fil de l'eau.
			"writer": object{"output": "file", "filename": o.CrowdSec.LogFile, "mode": "0640", "roll_size_mb": 10, "roll_keep": 2},
		},
	}}
}
