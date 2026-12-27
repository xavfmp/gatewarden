package api

import (
	"context"
	"encoding/json"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/directory"
	"gatewarden/internal/logs"
	"gatewarden/internal/settings"
)

// RouterConfig règle le routeur.
type RouterConfig struct {
	SetupToken   string           // exigé pour créer le premier compte
	Now          func() time.Time // horloge ; time.Now si nil
	Static       fs.FS            // interface web ; aucune si nil
	AllowProxied bool             // accepter les requêtes relayées par un proxy
	CertDir      string           // dossier « certificates » de Caddy
	CertErrors   CertErrors       // échecs d'obtention ; aucun si nil
	WAFEvents    WAFEvents        // requêtes signalées par le pare-feu ; aucune si nil
	CrowdSec     CrowdSec         // liaison avec CrowdSec ; non réglé si nil
	Blocklist    Blocklist        // bannissements connus de Caddy ; aucun si nil
	// SharedAddress renvoie l'adresse privée commune à tous les visiteurs, ou "".
	SharedAddress func() string
	Directory     *directory.Service     // annuaire des membres ; état inconnu si nil
	FreeDisk      func() (uint64, error) // octets libres dans DataDir ; non surveillé si nil
	StreamPorts   settings.PortRange     // ports ouverts aux streams ; aucun si vide
	DataDir       string                 // dossier de données, pour les sauvegardes
	Restart       func()                 // redémarre Gatewarden, une restauration étant prête ; ne doit pas bloquer
	AdminPort     int                    // port de l'interface, qu'un stream ne doit pas viser
	RequestLog    *logs.Service          // requêtes reçues par les sites ; nil si leur base n'a pas pu être ouverte
	// ConnectorImage est l'image des connecteurs, écrite dans le fichier à lancer.
	ConnectorImage string
	Alerts         Alerts         // envois des alertes ; état inconnu si nil
	Backups        Backups        // sauvegardes automatiques ; aucune si nil
	Countries      CountryUpdates // mise à jour de la base des pays ; sans elle si nil
	// BackupLock interdit deux sauvegardes ou restaurations à la fois. Backups a le même.
	BackupLock *sync.Mutex
	// RequestLogError dit pourquoi, par un code d'erreur.
	RequestLogError string
}

// router porte l'état partagé des handlers.
type router struct {
	service  *Service
	config   RouterConfig
	throttle *auth.Throttle
	codes    *auth.Throttle // essais de code à six chiffres, par compte
	// tickets sont les connexions en attente d'un code, par empreinte de jeton ; enrolling
	// les clés tirées mais pas encore actives, par session.
	tickets   *pending[ticket]
	enrolling *pending[string]
	backup    *sync.Mutex // une seule sauvegarde ou restauration à la fois
	mux       *http.ServeMux
	// lookup résout un nom ; remplacé par les tests.
	lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)
	// instance distingue ce processus : une sonde y reconnaît l'interface.
	instance string
	// scraped est la dernière lecture par un outil de supervision, en secondes Unix.
	scraped atomic.Int64
}

// NewRouter renvoie les routes de l'API.
func NewRouter(s *Service, cfg RouterConfig) http.Handler {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.BackupLock == nil {
		cfg.BackupLock = new(sync.Mutex)
	}
	rt := &router{service: s, config: cfg, backup: cfg.BackupLock, throttle: auth.NewThrottle(cfg.Now), mux: http.NewServeMux(),
		codes: auth.NewThrottle(cfg.Now), tickets: newPending[ticket](cfg.Now, ticketTime), enrolling: newPending[string](cfg.Now, enrollTime),
		lookup: net.DefaultResolver.LookupNetIP, instance: auth.NewToken()}
	rt.mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(instanceHeader, rt.instance)
		Health(w, r)
	})
	rt.authRoutes()
	rt.secondFactorRoutes()
	rt.hostRoutes()
	rt.userRoutes()
	rt.memberRoutes()
	rt.directoryRoutes()
	rt.dnsRoutes()
	rt.streamRoutes()
	rt.connectorRoutes()
	rt.customCertRoutes()
	rt.backupRoutes()
	rt.autoBackupRoutes()
	rt.securityRoutes()
	rt.logRoutes()
	rt.countryRoutes()
	rt.alertRoutes()
	rt.monitoringRoutes()
	rt.mux.HandleFunc("GET /api/certificates", rt.requireUser(rt.certificates))
	rt.mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { fail(w, http.StatusNotFound, "not_found") })
	if cfg.Static != nil {
		rt.mux.Handle("/", static(cfg.Static)) // « /api/ », plus précis, l'emporte
	}
	if cfg.AllowProxied {
		return securityHeaders(rt.mux)
	}
	return securityHeaders(directOnly(rt.mux))
}

// static sert les fichiers de l'interface ; tout autre chemin reçoit index.html.
func static(files fs.FS) http.Handler {
	server := http.FileServerFS(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if info, err := fs.Stat(files, name); err != nil || info.IsDir() {
			http.ServeFileFS(w, r, files, "index.html")
			return
		}
		server.ServeHTTP(w, r)
	})
}

// directOnly refuse ce qui arrive par un proxy. Caddy marque toujours ce qu'il
// relaie : un hôte visant le port 81 ne publie donc pas l'interface, quel que
// soit le nom ou l'adresse choisis comme cible.
func directOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range []string{"Forwarded", "Via", "X-Forwarded-For", "X-Forwarded-Host"} {
			if r.Header.Get(name) != "" {
				fail(w, http.StatusForbidden, "proxied")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// securityHeaders interdit l'affichage dans un cadre et les ressources externes.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// fail répond {"error": code} ; code est une clé de traduction.
func fail(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

// internalError journalise err et répond sans détail.
func internalError(w http.ResponseWriter, err error) {
	log.Printf("erreur interne : %v", err)
	fail(w, http.StatusInternalServerError, "internal")
}

// maxJSON borne un corps JSON : la page d'un domaine en 404 (host.MaxPageHTML), dont
// l'écriture en JSON peut doubler la taille, y tient avec le reste de la fiche.
const maxJSON = 256 << 10

// readJSON décode le corps dans v. Exiger ce type de contenu empêche un
// formulaire d'un autre site de déclencher une action.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "application/json" {
		fail(w, http.StatusUnsupportedMediaType, "bad_request")
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSON)).Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return false
	}
	return true
}
