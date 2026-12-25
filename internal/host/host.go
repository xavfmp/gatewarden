// Package host décrit un hôte (proxy, redirection, 404 ou portail) et vérifie sa saisie.
package host

// TLSMode dit comment un hôte est servi.
type TLSMode string

// Modes de certificat d'un hôte.
const (
	TLSNone     TLSMode = "none"     // HTTP seulement
	TLSACME     TLSMode = "acme"     // certificat public (Let's Encrypt par défaut)
	TLSInternal TLSMode = "internal" // autorité interne de Caddy
	TLSCustom   TLSMode = "custom"   // certificat importé
)

// Kind dit ce que fait un hôte des requêtes qu'il reçoit.
type Kind string

// Variantes d'hôte.
const (
	KindProxy    Kind = "proxy"    // relaie vers une cible
	KindRedirect Kind = "redirect" // redirige vers une autre adresse
	KindNotFound Kind = "notfound" // répond 404
	KindPortal   Kind = "portal"   // sert la page de connexion des membres
)

// Host sert un ou plusieurs noms de domaine. Scheme, TargetHost, TargetPort et
// SkipTargetVerify ne valent que pour un proxy, comme Security (CrowdSec vaut aussi
// pour le portail) et Protection ; RedirectURL, RedirectCode et
// KeepPath que pour une redirection.
type Host struct {
	ID               int64    `json:"id"`
	Kind             Kind     `json:"kind"`
	Domains          []string `json:"domains"`
	Scheme           string   `json:"scheme"` // http ou https, vers la cible
	TargetHost       string   `json:"targetHost"`
	TargetPort       int      `json:"targetPort"`
	TLS              TLSMode  `json:"tls"`
	ForceHTTPS       bool     `json:"forceHttps"`
	HSTS             bool     `json:"hsts"`
	HTTP3            bool     `json:"http3"`
	SkipTargetVerify bool     `json:"skipTargetVerify"` // cible https au certificat non vérifié
	Enabled          bool     `json:"enabled"`
	Version          int      `json:"version"` // refuse d'écraser une modification plus récente
	RedirectURL      string   `json:"redirectUrl"`
	RedirectCode     int      `json:"redirectCode"` // 301, 302, 307 ou 308
	KeepPath         bool     `json:"keepPath"`     // ajoute le chemin demandé à RedirectURL
	// DNSAccountID désigne le compte DNS utilisé pour le certificat (DNS-01) ;
	// nil : validation par HTTP.
	DNSAccountID *int64 `json:"dnsAccountId"`
	// CertificateID désigne le certificat importé, avec TLSCustom seulement.
	CertificateID *int64 `json:"certificateId"`
	// ConnectorID désigne le connecteur par lequel joindre la cible, qui se désigne
	// alors vue de là-bas ; nil : le réseau de Gatewarden. Pour un proxy seulement.
	ConnectorID *int64 `json:"connectorId"`
	// Security : pour un proxy seulement. Ses champs sont à plat en JSON.
	Security
	// Log : ce qui est gardé des requêtes, quelle que soit la variante.
	Log LogLevel `json:"log"`
	// Protection : pour un proxy seulement, à plat de même.
	Protection
	// Page : pour un domaine en 404 seulement, à plat de même.
	Page
}

// FieldError signale une saisie refusée. Code est une clé de traduction.
type FieldError struct {
	Field string `json:"field"` // nom JSON du champ
	Code  string `json:"code"`
}
