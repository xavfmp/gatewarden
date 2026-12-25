package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gatewarden/internal/settings"
	"gatewarden/internal/store"
)

// openExisting ouvre la base du serveur, qui peut rester en marche. Elle doit exister : une
// faute dans le dossier n'en crée pas une vide.
func openExisting(getenv func(string) string) (*store.Store, error) {
	cfg, err := settings.Load(getenv)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(cfg.DataDir, "gatewarden.db")
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("base introuvable : %w", err)
	}
	return store.Open(path)
}

// runDisable2FA retire la double authentification d'un compte, pour qui a la main sur la
// machine et n'a plus ni téléphone ni code de secours. Ses sessions sont fermées ; son mot
// de passe ne change pas.
func runDisable2FA(args []string, out io.Writer, getenv func(string) string) error {
	if len(args) != 1 {
		return errors.New("usage : gatewarden disable-2fa <adresse>")
	}
	db, err := openExisting(getenv)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx := context.Background()
	email := strings.ToLower(strings.TrimSpace(args[0]))
	id, _, err := db.Credentials(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("aucun compte %q", email)
	}
	if err != nil {
		return err
	}
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.DisableSecondFactor(tx, id, ""); err != nil {
			return err
		}
		return store.AddAudit(tx, time.Now(), "console", "user.2fa.disable", email, "")
	})
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("%s n'a pas la double authentification", email)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Double authentification de %s retirée. Son mot de passe reste le même.\n", email)
	return nil
}
