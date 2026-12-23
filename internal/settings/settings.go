// Package settings lit les réglages de Gatewarden dans l'environnement.
package settings

import (
	"fmt"
	"net/url"
	"strings"
)

// Settings rassemble les réglages fixés au démarrage.
type Settings struct {
	DataDir     string // base SQLite et certificats (GATEWARDEN_DATA_DIR)
	AdminAddr   string // écoute de l'interface (GATEWARDEN_ADMIN_ADDR)
	CaddyBin    string // binaire Caddy (GATEWARDEN_CADDY_BIN)
	CaddySocket string // socket Unix de l'API d'administration (GATEWARDEN_CADDY_SOCKET)
	ACMEEmail   string // contact transmis à l'autorité (GATEWARDEN_ACME_EMAIL)
	ACMECA      string // annuaire ACME, vide pour Let's Encrypt (GATEWARDEN_ACME_CA)
	ACMECARoot  string // racine PEM de cette autorité, pour les tests (GATEWARDEN_ACME_CA_ROOT)
	// interface accessible derrière un proxy (GATEWARDEN_ADMIN_ALLOW_PROXY=true)
	AdminAllowProxy bool
	// résolveurs DNS de la vérification de propagation (DNS-01), séparés par des
	// virgules (GATEWARDEN_ACME_DNS_RESOLVERS) ; vide : ceux du système
	ACMEDNSResolvers []string
}

// Load lit les réglages avec getenv (os.Getenv en production) et applique les
// valeurs par défaut.
func Load(getenv func(string) string) (Settings, error) {
	or := func(key, def string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return def
	}
	s := Settings{
		DataDir:     or("GATEWARDEN_DATA_DIR", "/data"),
		AdminAddr:   or("GATEWARDEN_ADMIN_ADDR", ":81"),
		CaddyBin:    or("GATEWARDEN_CADDY_BIN", "/usr/bin/caddy"),
		CaddySocket: or("GATEWARDEN_CADDY_SOCKET", "/run/gatewarden/caddy.sock"),
		ACMEEmail:   getenv("GATEWARDEN_ACME_EMAIL"),
		ACMECA:      getenv("GATEWARDEN_ACME_CA"),
		ACMECARoot:  getenv("GATEWARDEN_ACME_CA_ROOT"),

		AdminAllowProxy: getenv("GATEWARDEN_ADMIN_ALLOW_PROXY") == "true",
	}
	for _, r := range strings.Split(getenv("GATEWARDEN_ACME_DNS_RESOLVERS"), ",") {
		if r = strings.TrimSpace(r); r != "" {
			s.ACMEDNSResolvers = append(s.ACMEDNSResolvers, r)
		}
	}
	if s.ACMECA != "" {
		u, err := url.Parse(s.ACMECA)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return Settings{}, fmt.Errorf("GATEWARDEN_ACME_CA : URL https attendue, reçu %q", s.ACMECA)
		}
	}
	return s, nil
}
