// Package host décrit un hôte proxy et vérifie sa saisie.
package host

// TLSMode dit comment un hôte est servi.
type TLSMode string

// Modes de certificat d'un hôte.
const (
	TLSNone     TLSMode = "none"     // HTTP seulement
	TLSACME     TLSMode = "acme"     // certificat public (Let's Encrypt par défaut)
	TLSInternal TLSMode = "internal" // autorité interne de Caddy
)

// ProxyHost relaie un ou plusieurs noms de domaine vers une cible.
type ProxyHost struct {
	ID               int64    `json:"id"`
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
	// DNSAccountID désigne le compte DNS utilisé pour le certificat (DNS-01) ;
	// nil : validation par HTTP.
	DNSAccountID *int64 `json:"dnsAccountId"`
}

// FieldError signale une saisie refusée. Code est une clé de traduction.
type FieldError struct {
	Field string `json:"field"` // nom JSON du champ
	Code  string `json:"code"`
}
