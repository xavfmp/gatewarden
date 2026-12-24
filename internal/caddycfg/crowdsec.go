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
