// Package dnsprovider décrit les fournisseurs DNS que l'image embarque, pour les
// certificats obtenus par DNS-01 : leurs réglages, et la vérification d'une
// saisie.
//
// Ajouter un fournisseur : une ligne « --with github.com/caddy-dns/<id> » dans le
// Dockerfile, une entrée ci-dessous, et les tests confirment les noms.
package dnsprovider

import (
	"slices"
	"strings"

	"gatewarden/internal/host"
)

// Field est un réglage d'un fournisseur.
type Field struct {
	Key      string `json:"key"`    // nom JSON attendu par le module Caddy
	Secret   bool   `json:"secret"` // jamais renvoyé par l'API
	Required bool   `json:"required"`
	// File : la saisie est le contenu d'un fichier ; Caddy en reçoit le chemin.
	File    bool   `json:"file"`
	Example string `json:"-"` // valeur factice au format accepté, pour les tests
}

// Provider est un fournisseur DNS.
type Provider struct {
	ID     string  `json:"id"` // nom du module Caddy « dns.providers.<id> »
	Name   string  `json:"name"`
	Fields []Field `json:"fields"`
}

// Tailles maximales d'une valeur.
const (
	maxValue = 4096
	maxFile  = 16 << 10
)

// Raccourcis pour le catalogue : réglage obligatoire, secret ou non ; facultatif.
func secret(key string) Field {
	return Field{Key: key, Secret: true, Required: true, Example: "0123456789012345678901234567890123456789"}
}
func value(key, example string) Field {
	return Field{Key: key, Required: true, Example: example}
}
func optional(f Field) Field { f.Required = false; return f }

// catalog est trié par nom affiché.
var catalog = []Provider{
	{"acmedns", "acme-dns", []Field{value("server_url", "https://auth.example.org"), value("username", "u"), secret("password"), value("subdomain", "s")}},
	{"azure", "Azure DNS", []Field{value("subscription_id", "s"), value("resource_group_name", "g"), value("tenant_id", "t"), value("client_id", "c"), secret("client_secret")}},
	{"cloudflare", "Cloudflare", []Field{secret("api_token"), optional(secret("zone_token"))}},
	{"desec", "deSEC", []Field{secret("token")}},
	{"digitalocean", "DigitalOcean", []Field{secret("auth_token")}},
	{"duckdns", "DuckDNS", []Field{secret("api_token")}},
	{"gandi", "Gandi", []Field{secret("bearer_token")}},
	{"godaddy", "GoDaddy", []Field{secret("api_token")}},
	{"googleclouddns", "Google Cloud DNS", []Field{value("gcp_project", "p"), {Key: "gcp_application_default", Secret: true, Required: true, File: true, Example: `{"type":"service_account","client_email":"a@p.iam.gserviceaccount.com","private_key":"x"}`}}},
	{"hetzner", "Hetzner", []Field{secret("api_token")}},
	{"infomaniak", "Infomaniak", []Field{secret("api_token")}},
	{"ionos", "IONOS", []Field{secret("auth_api_token")}},
	{"linode", "Linode", []Field{secret("api_token")}},
	{"namecheap", "Namecheap", []Field{value("user", "u"), secret("api_key"), optional(value("client_ip", "192.0.2.1"))}},
	{"netlify", "Netlify", []Field{secret("personal_access_token")}},
	{"ovh", "OVH", []Field{value("endpoint", "ovh-eu"), value("application_key", "k"), secret("application_secret"), secret("consumer_key")}},
	{"porkbun", "Porkbun", []Field{value("api_key", "pk1_x"), secret("api_secret_key")}},
	{"powerdns", "PowerDNS", []Field{value("server_url", "http://127.0.0.1:8081"), optional(value("server_id", "localhost")), secret("api_token")}},
	{"rfc2136", "RFC 2136 (BIND, Knot…)", []Field{value("server", "192.0.2.53:53"), value("key_name", "gatewarden."), value("key_alg", "hmac-sha256"),
		{Key: "key", Secret: true, Required: true, Example: "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"}}},
	{"route53", "AWS Route 53", []Field{value("access_key_id", "AKIAEXAMPLE"), secret("secret_access_key"), optional(value("region", "eu-west-3")), optional(value("hosted_zone_id", "Z1"))}},
	{"scaleway", "Scaleway", []Field{secret("secret_key"), value("organization_id", "00000000-0000-0000-0000-000000000000")}},
	{"vultr", "Vultr", []Field{secret("api_token")}},
}

// All renvoie le catalogue ; l'appelant ne doit pas le modifier.
func All() []Provider { return catalog }

// Find renvoie le fournisseur id.
func Find(id string) (Provider, bool) {
	i := slices.IndexFunc(catalog, func(p Provider) bool { return p.ID == id })
	if i < 0 {
		return Provider{}, false
	}
	return catalog[i], true
}

// Check vérifie les réglages saisis pour le fournisseur id : une erreur par
// champ au plus. Une valeur contenant « { » est refusée, Caddy y lirait une
// variable (et donc, par exemple, le contenu d'un fichier) ; « } » aussi, car
// Caddy réécrit « \} » et le masque ne reconnaîtrait plus le secret.
func Check(id string, values map[string]string) []host.FieldError {
	provider, ok := Find(id)
	if !ok {
		return []host.FieldError{{Field: "provider", Code: "invalid"}}
	}
	var errs []host.FieldError
	known := map[string]bool{}
	for _, f := range provider.Fields {
		known[f.Key] = true
		v := values[f.Key]
		limit := maxValue
		if f.File {
			limit = maxFile
		}
		switch {
		case v == "":
			if f.Required {
				errs = append(errs, host.FieldError{Field: f.Key, Code: "required"})
			}
		case len(v) > limit || (!f.File && strings.ContainsAny(v, "{}")) || (f.File && !validFile(v)):
			errs = append(errs, host.FieldError{Field: f.Key, Code: "invalid"})
		}
	}
	var unknown []string
	for key := range values {
		if !known[key] {
			unknown = append(unknown, key)
		}
	}
	slices.Sort(unknown)
	for _, key := range unknown {
		errs = append(errs, host.FieldError{Field: key, Code: "invalid"})
	}
	return errs
}
