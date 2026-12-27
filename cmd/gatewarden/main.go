// Command gatewarden gère un reverse proxy Caddy à partir d'une base SQLite et
// d'une interface web.
package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"gatewarden/internal/alert"
	"gatewarden/internal/api"
	"gatewarden/internal/auth"
	"gatewarden/internal/autobackup"
	"gatewarden/internal/backup"
	"gatewarden/internal/caddycfg"
	"gatewarden/internal/certs"
	"gatewarden/internal/crowdsec"
	"gatewarden/internal/directory"
	"gatewarden/internal/engine"
	"gatewarden/internal/geoip"
	"gatewarden/internal/logs"
	"gatewarden/internal/portal"
	"gatewarden/internal/settings"
	"gatewarden/internal/store"
	"gatewarden/internal/tunnel"
	"gatewarden/internal/version"
	"gatewarden/internal/waf"
	"gatewarden/web"
)

// maxEvents est le nombre de requêtes signalées par le WAF gardées en mémoire.
const maxEvents = 500

// main lance le serveur, ou la commande demandée, et quitte avec un code non nul en cas d'erreur.
func main() {
	syscall.Umask(0o077) // tout fichier créé (base, certificats, clés) reste privé
	if err := dispatch(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

// dispatch exécute la commande args, ou le serveur si elle est vide.
func dispatch(args []string) error {
	if len(args) == 0 {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return serve(ctx, run)
	}
	switch args[0] {
	case "reset-password":
		return runReset(args[1:], os.Stdin, os.Stdout, os.Getenv)
	case "disable-2fa":
		return runDisable2FA(args[1:], os.Stdout, os.Getenv)
	case "version":
		fmt.Println(version.Version)
		return nil
	case "backup":
		return runBackup(args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv)
	}
	return fmt.Errorf("commande inconnue %q ; commandes disponibles : reset-password <adresse>, disable-2fa <adresse>, backup, version", args[0])
}

// serve lance run, et le relance tant qu'il le demande. Rester dans le même
// processus évite de dépendre de la politique de redémarrage de Docker.
func serve(ctx context.Context, run func(context.Context) (restart bool, err error)) error {
	for {
		restart, err := run(ctx)
		if err != nil || !restart || ctx.Err() != nil {
			return err
		}
	}
}

// run ouvre la base, lance Caddy et sert l'interface jusqu'à la fin de ctx.
// restart est vrai si une restauration est prête à être mise en place : rien
// n'est plus ouvert, il suffit de rappeler run.
func run(ctx context.Context) (restart bool, err error) {
	cfg, err := settings.Load(os.Getenv)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return false, err
	}
	tmp := backup.TempDir(cfg.DataDir)
	if err := os.RemoveAll(tmp); err != nil {
		return false, err
	}
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return false, err
	}
	if restored, err := backup.Apply(cfg.DataDir); err != nil {
		return false, fmt.Errorf("restauration : %w", err)
	} else if restored {
		log.Printf("sauvegarde restaurée ; état précédent dans %s", filepath.Join(cfg.DataDir, backup.PreviousName))
	}
	db, err := store.Open(filepath.Join(cfg.DataDir, "gatewarden.db"))
	if err != nil {
		return false, err
	}
	defer db.Close()

	options := caddycfg.Options{
		AdminSocket: cfg.CaddySocket, DataDir: cfg.DataDir,
		ACMEEmail: cfg.ACMEEmail, ACMECA: cfg.ACMECA, ACMECARoot: cfg.ACMECARoot,
		KeepSessionCookie: cfg.AdminAllowProxy,
		DNSResolvers:      cfg.ACMEDNSResolvers,
		PortalSocket:      cfg.PortalSocket(),
	}
	// Sans journal des requêtes, tout le reste marche : l'interface dit ce qui manque.
	requestLog, requestLogError := openRequestLog(ctx, db, cfg.DataDir)
	options.RequestLog = requestLog != nil
	var cs *crowdsec.Client
	if cfg.CrowdSecURL != "" {
		options.CrowdSec = &caddycfg.CrowdSec{URL: cfg.CrowdSecURL, Key: cfg.CrowdSecKey, LogFile: cfg.AccessLog}
		cs = &crowdsec.Client{URL: cfg.CrowdSecURL, Key: cfg.CrowdSecKey}
	}
	// Caddy démarre vide, puis reçoit la configuration de la base : si elle est
	// refusée, l'interface reste disponible pour la corriger.
	empty, err := caddycfg.Build(nil, nil, options)
	if err != nil {
		return false, err
	}
	caddy := engine.New(cfg.CaddyBin, cfg.CaddySocket)
	// Le WAF écrit les envois sur disque le temps de les analyser : dans /data,
	// comme tout ce qui est sensible, et non dans la couche du conteneur.
	caddy.Env = []string{"TMPDIR=" + tmp}
	service := api.NewService(db, caddy, options)
	// Les connecteurs appellent Gatewarden sur ce port ; Caddy joint leurs cibles par
	// des sockets, à côté de la sienne.
	tunnels, err := tunnel.NewGateway(cfg.WireGuardPort, filepath.Join(filepath.Dir(cfg.CaddySocket), "remote"))
	if err != nil {
		return false, fmt.Errorf("connecteurs : %w", err)
	}
	defer tunnels.Close()
	service.Tunnels = tunnels
	// Les journaux de Caddy passent par le masque des secrets, puis par le relevé
	// du WAF, qui retire ce que les visiteurs ont envoyé, avant d'aller sur la
	// sortie d'erreur et au relevé des échecs de certificat.
	failures := certs.NewCollector()
	events := waf.NewCollector(maxEvents, io.MultiWriter(os.Stderr, failures))
	caddy.Stderr = service.Secrets.Writer(events)
	if requestLog != nil {
		requestLog.SetOther(caddy.Stderr)
		caddy.Stdout = requestLog
		events.OnEvent = requestLog.WAF
		defer func() { // après l'arrêt de Caddy, dont les dernières lignes comptent
			if err := requestLog.Close(); err != nil {
				log.Printf("journal des requêtes : %v", err)
			}
		}()
	}
	// Le portail répond avant que Caddy ne serve un site réservé.
	pages, err := fs.Sub(web.Portal, "dist-portal")
	if err != nil {
		return false, err
	}
	people := directory.New(db)
	members := portal.New(db, portal.Config{Static: pages, Directory: people})
	defer members.Close()
	portalDown := make(chan error, 1)
	go func() { portalDown <- members.Serve(cfg.PortalSocket()) }()
	startup, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := caddy.Start(startup, empty); ctx.Err() != nil {
		caddy.Stop(context.Background())
		return false, nil // arrêt demandé pendant le démarrage
	} else if err != nil {
		return false, err
	}
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		caddy.Stop(shutdown)
	}()
	service.Reapply(startup)

	certDir := filepath.Join(cfg.DataDir, "caddy", "certificates")
	// Les alertes regardent tout ce qui précède : elles s'arrêtent les premières.
	alerts := alert.New(db, alertSources(service, tunnels, requestLog, cs, failures, certDir, cfg.DataDir), cfg.AlertMinute)
	watching, stopWatching := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() { defer close(watched); alerts.Run(watching) }()
	defer func() { stopWatching(); <-watched }()

	backupLock := new(sync.Mutex)
	backups := autobackup.New(db, cfg.DataDir, version.Version, backupLock, cfg.AlertMinute)
	copying := make(chan struct{})
	go func() { defer close(copying); backups.Run(watching) }()
	defer func() { stopWatching(); <-copying }()

	countries := geoip.NewUpdater(filepath.Join(cfg.DataDir, "countries"))
	locating := make(chan struct{})
	go func() { defer close(locating); countries.Run(watching) }()
	defer func() { stopWatching(); <-locating }()

	// Tant qu'aucun compte n'existe, un jeton affiché ici permet de le créer.
	setupToken := ""
	if has, err := db.HasUsers(ctx); err != nil {
		return false, err
	} else if !has {
		setupToken = auth.NewToken()
		log.Printf("aucun compte : jeton d'initialisation %s", setupToken)
	}
	ui, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return false, err
	}
	restarting := make(chan struct{}) // fermé quand une restauration est prête
	handler := api.NewRouter(service, api.RouterConfig{SetupToken: setupToken, Static: ui,
		AllowProxied: cfg.AdminAllowProxy,
		Alerts:       alerts,
		Backups:      backups, BackupLock: backupLock,
		Countries: countries,
		CertDir:   certDir, CertErrors: failures, WAFEvents: events,
		Directory: people, CrowdSec: cs, Blocklist: caddy, SharedAddress: func() string { return crowdsec.SharedAddress(cfg.AccessLog) },
		FreeDisk:   func() (uint64, error) { return freeDisk(cfg.DataDir) },
		RequestLog: requestLog, RequestLogError: requestLogError,
		DataDir: cfg.DataDir, Restart: sync.OnceFunc(func() { close(restarting) }),
		ConnectorImage: cmp.Or(cfg.ConnectorImage, version.ConnectorImage()),
		StreamPorts:    cfg.StreamPorts, AdminPort: cfg.AdminPort()})
	srv := &http.Server{Addr: cfg.AdminAddr, Handler: handler,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}

	// Si Caddy ou le portail meurt, Gatewarden s'arrête en erreur : Docker relance
	// le tout.
	var crashed error
	stopped := make(chan struct{}) // fermé quand les requêtes en cours sont finies
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
		case <-restarting:
			restart = true
		case <-caddy.Done():
			if ctx.Err() == nil {
				crashed = errors.New("caddy s'est arrêté")
			}
		case err := <-portalDown:
			crashed = fmt.Errorf("le portail s'est arrêté : %w", err)
		}
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	log.Printf("Gatewarden %s, interface sur %s", version.Version, cfg.AdminAddr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return false, err
	}
	// ListenAndServe rend la main dès le début de l'arrêt : on attend sa fin
	// avant de fermer Caddy et la base.
	<-stopped
	return restart, crashed
}

// alertSources dit aux alertes où regarder.
func alertSources(service *api.Service, tunnels *tunnel.Gateway, requests *logs.Service, cs *crowdsec.Client, failures api.CertErrors, certDir, dataDir string) alert.Sources {
	out := alert.Sources{
		Connectors:  tunnels.Status,
		Dial:        tunnels.Dial,
		ConfigError: func() bool { return service.LastError() != "" },
		FreeDisk:    func() (uint64, error) { return freeDisk(dataDir) },
		Certificates: func(state store.Snapshot) (states []alert.CertState, err error) {
			list, err := api.Certificates(state, certDir, failures, time.Now())
			for _, c := range list {
				states = append(states, alert.CertState{Domain: c.Domain, State: c.State})
			}
			return states, err
		},
	}
	if requests != nil {
		out.Requests = requests.Recent
	}
	if cs != nil {
		out.CrowdSec = cs.State
	}
	return out
}

// freeDisk renvoie la place libre du disque de dir, en octets.
func freeDisk(dir string) (uint64, error) {
	var fs syscall.Statfs_t
	err := syscall.Statfs(dir, &fs)
	return fs.Bavail * uint64(fs.Frsize), err
}

// openRequestLog ouvre le journal des requêtes. S'il ne peut pas l'être, code dit
// pourquoi à l'interface ; Gatewarden continue sans lui.
func openRequestLog(ctx context.Context, db *store.Store, dataDir string) (service *logs.Service, code string) {
	settings, err := db.LogSettings(ctx)
	var requests *logs.Store
	if err == nil {
		requests, err = logs.Open(filepath.Join(dataDir, "logs.db"))
	}
	if err != nil {
		log.Printf("requêtes non journalisées : %v", err)
		if errors.Is(err, store.ErrTooNew) {
			return nil, "logs_too_new"
		}
		return nil, "logs_unavailable"
	}
	return logs.New(requests, logs.Options{Settings: settings, FreeDisk: func() (uint64, error) { return freeDisk(dataDir) }}), ""
}
