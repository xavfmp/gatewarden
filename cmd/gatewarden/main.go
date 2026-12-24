// Command gatewarden gère un reverse proxy Caddy à partir d'une base SQLite et
// d'une interface web.
package main

import (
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

	"gatewarden/internal/api"
	"gatewarden/internal/auth"
	"gatewarden/internal/backup"
	"gatewarden/internal/caddycfg"
	"gatewarden/internal/certs"
	"gatewarden/internal/crowdsec"
	"gatewarden/internal/directory"
	"gatewarden/internal/engine"
	"gatewarden/internal/portal"
	"gatewarden/internal/settings"
	"gatewarden/internal/store"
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
	case "version":
		fmt.Println(version.Version)
		return nil
	case "backup":
		return runBackup(args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv)
	}
	return fmt.Errorf("commande inconnue %q ; commandes disponibles : reset-password <adresse>, backup, version", args[0])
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
	// Les journaux de Caddy passent par le masque des secrets, puis par le relevé
	// du WAF, qui retire ce que les visiteurs ont envoyé, avant d'aller sur la
	// sortie d'erreur et au relevé des échecs de certificat.
	failures := certs.NewCollector()
	events := waf.NewCollector(maxEvents, io.MultiWriter(os.Stderr, failures))
	caddy.Stderr = service.Secrets.Writer(events)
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
		CertDir:      filepath.Join(cfg.DataDir, "caddy", "certificates"), CertErrors: failures, WAFEvents: events,
		Directory: people, CrowdSec: cs, Blocklist: caddy, SharedAddress: func() string { return crowdsec.SharedAddress(cfg.AccessLog) },
		FreeDisk: func() (uint64, error) {
			var fs syscall.Statfs_t
			err := syscall.Statfs(cfg.DataDir, &fs)
			return fs.Bavail * uint64(fs.Bsize), err
		},
		DataDir: cfg.DataDir, Restart: sync.OnceFunc(func() { close(restarting) }),
		StreamPorts: cfg.StreamPorts, AdminPort: cfg.AdminPort()})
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
