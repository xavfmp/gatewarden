// Command gatewarden gère un reverse proxy Caddy à partir d'une base SQLite et
// d'une interface web.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gatewarden/internal/api"
	"gatewarden/internal/settings"
)

// main lance run et quitte avec un code non nul en cas d'erreur.
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// run sert l'interface jusqu'à un signal d'arrêt.
func run() error {
	cfg, err := settings.Load(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", api.Health)
	srv := &http.Server{Addr: cfg.AdminAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	log.Printf("interface sur %s", cfg.AdminAddr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
