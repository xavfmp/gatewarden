// Package settings lit les réglages de Gatewarden dans l'environnement.
package settings

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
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
	// ports publiés pour les streams, un seul ou une plage (GATEWARDEN_STREAM_PORTS) ;
	// vide : streams désactivés
	StreamPorts PortRange
	// port UDP publié pour les connecteurs (GATEWARDEN_WIREGUARD_PORT) ; 0 :
	// connecteurs non proposés
	WireGuardPort int
	// image des connecteurs, écrite dans le fichier à lancer sur la machine distante
	// (GATEWARDEN_CONNECTOR_IMAGE) ; vide : celle de cette version
	ConnectorImage string
	// API locale de CrowdSec et clé de lecture (GATEWARDEN_CROWDSEC_URL et
	// GATEWARDEN_CROWDSEC_KEY) ; vides : CrowdSec n'est pas proposé
	CrowdSecURL, CrowdSecKey string
	// journal d'accès lu par CrowdSec (GATEWARDEN_ACCESS_LOG)
	AccessLog string
	// durée d'une « minute » des alertes (GATEWARDEN_ALERT_MINUTE), réservée aux
	// essais : tous leurs délais raccourcissent avec elle
	AlertMinute time.Duration
}

// PortalSocket est la socket Unix du portail, à côté de celle de Caddy.
func (s Settings) PortalSocket() string {
	return filepath.Join(filepath.Dir(s.CaddySocket), "portal.sock")
}

// crowdsecKeyRE exclut notamment les accolades, que Caddy interpréterait.
var crowdsecKeyRE = regexp.MustCompile(`^[A-Za-z0-9_+/=.-]{16,256}$`)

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

		CrowdSecURL: getenv("GATEWARDEN_CROWDSEC_URL"),
		CrowdSecKey: getenv("GATEWARDEN_CROWDSEC_KEY"),
		AccessLog:   or("GATEWARDEN_ACCESS_LOG", "/var/log/gatewarden/access.log"),

		ConnectorImage:  getenv("GATEWARDEN_CONNECTOR_IMAGE"),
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
	if s.CrowdSecURL != "" || s.CrowdSecKey != "" {
		u, err := url.Parse(s.CrowdSecURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || strings.ContainsAny(s.CrowdSecURL, "{}?#") {
			return Settings{}, fmt.Errorf("GATEWARDEN_CROWDSEC_URL : adresse attendue, par exemple http://crowdsec:8080, reçu %q", s.CrowdSecURL)
		}
		// La clé n'est pas recopiée : ce message va dans les journaux.
		if !crowdsecKeyRE.MatchString(s.CrowdSecKey) {
			return Settings{}, errors.New("GATEWARDEN_CROWDSEC_KEY : 16 lettres ou chiffres au moins, par exemple le résultat de « openssl rand -hex 32 »")
		}
	}
	s.AlertMinute = time.Minute
	if v := getenv("GATEWARDEN_ALERT_MINUTE"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 100*time.Millisecond || d > time.Minute {
			return Settings{}, fmt.Errorf("GATEWARDEN_ALERT_MINUTE : durée de 100ms à 1m attendue, reçu %q", v)
		}
		s.AlertMinute = d
	}
	var err error
	if s.StreamPorts, err = parsePortRange(strings.TrimSpace(getenv("GATEWARDEN_STREAM_PORTS")), 80, 443, s.AdminPort()); err != nil {
		return Settings{}, fmt.Errorf("GATEWARDEN_STREAM_PORTS : %w", err)
	}
	if s.WireGuardPort, err = parseUDPPort(strings.TrimSpace(getenv("GATEWARDEN_WIREGUARD_PORT")), s.StreamPorts); err != nil {
		return Settings{}, fmt.Errorf("GATEWARDEN_WIREGUARD_PORT : %w", err)
	}
	return s, nil
}

// parseUDPPort lit le port des connecteurs, 0 s'il est vide. Il ne peut être ni
// celui de HTTP/3, ni un port de stream.
func parseUDPPort(s string, streams PortRange) (int, error) {
	if s == "" {
		return 0, nil
	}
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("port attendu, par exemple 51820, reçu %q", s)
	}
	if port == 443 || streams.Contains(port) {
		return 0, fmt.Errorf("le port %d est déjà utilisé par Gatewarden", port)
	}
	return port, nil
}
