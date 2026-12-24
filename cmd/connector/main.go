// Command connector est le connecteur de Gatewarden : lancé près de services distants,
// il l'appelle en WireGuard et joint ces services à sa demande. Il n'ouvre aucun port
// et n'a besoin d'aucun droit.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"gatewarden/internal/connector"
	"gatewarden/internal/tunnel"
	"gatewarden/internal/version"
)

// main lance le connecteur, ou la commande demandée.
func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := dispatch(ctx, os.Args[1:], os.Getenv, os.Stdout); err != nil {
		log.Fatal(err)
	}
}

// dispatch exécute la commande args, ou le connecteur si elle est vide.
func dispatch(ctx context.Context, args []string, getenv func(string) string, out io.Writer) error {
	if len(args) == 1 && args[0] == "version" {
		_, err := fmt.Fprintln(out, version.Version)
		return err
	}
	if len(args) > 1 || len(args) == 1 && args[0] != "health" {
		return fmt.Errorf("commande inconnue %q ; commandes disponibles : health, version", strings.Join(args, " "))
	}
	token, err := loadToken(getenv)
	if err != nil {
		return err
	}
	if len(args) == 1 {
		return health(token)
	}
	allow, err := tunnel.ParseAllow(getenv("GATEWARDEN_ALLOW"))
	if err != nil {
		return fmt.Errorf("GATEWARDEN_ALLOW : %w", err)
	}
	agent := &tunnel.Agent{Token: token, Allow: allow, Version: version.Version, Logf: log.Printf}
	log.Printf("connecteur Gatewarden %s", version.Version)
	if err := serveHealth(ctx, token, agent.Connected); err != nil {
		return err
	}
	return agent.Run(ctx)
}

// loadToken lit le jeton dans l'environnement, ou dans un fichier (secret Docker).
func loadToken(getenv func(string) string) (connector.Token, error) {
	text := getenv("GATEWARDEN_TOKEN")
	if path := getenv("GATEWARDEN_TOKEN_FILE"); path != "" {
		if text != "" {
			return connector.Token{}, errors.New("GATEWARDEN_TOKEN et GATEWARDEN_TOKEN_FILE : un seul des deux")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return connector.Token{}, fmt.Errorf("GATEWARDEN_TOKEN_FILE : %w", err)
		}
		text = string(data)
	}
	if strings.TrimSpace(text) == "" {
		return connector.Token{}, errors.New("GATEWARDEN_TOKEN manque : copiez le jeton donné par Gatewarden, page « Connecteurs »")
	}
	token, err := connector.ParseToken(text)
	if err != nil {
		return token, fmt.Errorf("GATEWARDEN_TOKEN : %w", err)
	}
	return token, nil
}

// healthSocket nomme la socket de la sonde. Abstraite, elle n'a pas de fichier : le
// conteneur est en lecture seule. Propre au jeton : avec le réseau de la machine, deux
// connecteurs se gêneraient.
func healthSocket(token connector.Token) string {
	sum := sha256.Sum256([]byte("gatewarden-connector " + token.Encode()))
	return "@gatewarden-connector-" + hex.EncodeToString(sum[:8])
}

// serveHealth répond « ok » à la sonde tant que connected est vrai, jusqu'à la fin de ctx.
func serveHealth(ctx context.Context, token connector.Token, connected func() bool) error {
	l, err := net.Listen("unix", healthSocket(token))
	if err != nil {
		return fmt.Errorf("un connecteur tourne déjà ici avec ce jeton : %w", err)
	}
	context.AfterFunc(ctx, func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if connected() {
				io.WriteString(c, "ok")
			}
			c.Close()
		}
	}()
	return nil
}

// health interroge le connecteur qui tourne dans ce conteneur (sonde de Docker).
func health(token connector.Token) error {
	c, err := net.DialTimeout("unix", healthSocket(token), 2*time.Second)
	if err != nil {
		return errors.New("le connecteur ne tourne pas")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if answer, _ := io.ReadAll(c); string(answer) != "ok" {
		return errors.New("pas connecté à Gatewarden")
	}
	return nil
}
