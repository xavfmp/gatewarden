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
	"syscall"
	"time"

	"gatewarden/internal/api"
	"gatewarden/internal/auth"
	"gatewarden/internal/caddycfg"
	"gatewarden/internal/certs"
	"gatewarden/internal/engine"
	"gatewarden/internal/settings"
	"gatewarden/internal/store"
	"gatewarden/web"
)

// main lance le serveur, ou la commande demandée, et quitte avec un code non nul en cas d'erreur.
func main() {
	command := run
	if len(os.Args) > 1 {
		command = func() error {
			if os.Args[1] != "reset-password" {
				return fmt.Errorf("commande inconnue %q ; commande disponible : reset-password <adresse>", os.Args[1])
			}
			syscall.Umask(0o077)
			return runReset(os.Args[2:], os.Stdin, os.Stdout, os.Getenv)
		}
	}
	if err := command(); err != nil {
		log.Fatal(err)
	}
}

// run ouvre la base, lance Caddy et sert l'interface jusqu'à un signal d'arrêt.
func run() error {
	// Tout fichier créé ensuite (base, certificats, clés) reste privé.
	syscall.Umask(0o077)
	cfg, err := settings.Load(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	db, err := store.Open(filepath.Join(cfg.DataDir, "gatewarden.db"))
	if err != nil {
		return err
	}
	defer db.Close()

	options := caddycfg.Options{
		AdminSocket: cfg.CaddySocket, DataDir: cfg.DataDir,
		ACMEEmail: cfg.ACMEEmail, ACMECA: cfg.ACMECA, ACMECARoot: cfg.ACMECARoot,
		KeepSessionCookie: cfg.AdminAllowProxy,
		DNSResolvers:      cfg.ACMEDNSResolvers,
	}
	// Caddy démarre vide, puis reçoit la configuration de la base : si elle est
	// refusée, l'interface reste disponible pour la corriger.
	empty, err := caddycfg.Build(nil, nil, options)
	if err != nil {
		return err
	}
	caddy := engine.New(cfg.CaddyBin, cfg.CaddySocket)
	service := api.NewService(db, caddy, options)
	// Les journaux de Caddy passent par le masque des secrets DNS, puis vont sur
	// la sortie d'erreur et au relevé des échecs de certificat.
	failures := certs.NewCollector()
	caddy.Stderr = service.Secrets.Writer(io.MultiWriter(os.Stderr, failures))
	startup, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := caddy.Start(startup, empty); err != nil {
		return err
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
		return err
	} else if !has {
		setupToken = auth.NewToken()
		log.Printf("aucun compte : jeton d'initialisation %s", setupToken)
	}
	ui, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return err
	}
	handler := api.NewRouter(service, api.RouterConfig{SetupToken: setupToken, Static: ui,
		AllowProxied: cfg.AdminAllowProxy,
		CertDir:      filepath.Join(cfg.DataDir, "caddy", "certificates"), CertErrors: failures,
		StreamPorts: cfg.StreamPorts, AdminPort: cfg.AdminPort()})
	srv := &http.Server{Addr: cfg.AdminAddr, Handler: handler,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}

	// Si Caddy meurt, Gatewarden s'arrête en erreur : Docker relance le tout.
	var crashed error
	stopped := make(chan struct{}) // fermé quand les requêtes en cours sont finies
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
		case <-caddy.Done():
			if ctx.Err() == nil {
				crashed = errors.New("caddy s'est arrêté")
			}
		}
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	log.Printf("interface sur %s", cfg.AdminAddr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	// ListenAndServe rend la main dès le début de l'arrêt : on attend sa fin
	// avant de fermer Caddy et la base.
	<-stopped
	return crashed
}
