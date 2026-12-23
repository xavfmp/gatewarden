package main

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/settings"
	"gatewarden/internal/store"
)

// runReset remplace le mot de passe d'un compte, pour qui a la main sur la
// machine : « gatewarden reset-password adresse ». Le mot de passe est lu sur in ;
// s'il est vide, il est tiré au hasard et affiché. Les sessions du compte sont
// fermées. Le serveur peut rester en marche.
func runReset(args []string, in io.Reader, out io.Writer, getenv func(string) string) error {
	if len(args) != 1 {
		return errors.New("usage : gatewarden reset-password <adresse>")
	}
	cfg, err := settings.Load(getenv)
	if err != nil {
		return err
	}
	path := filepath.Join(cfg.DataDir, "gatewarden.db")
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("base introuvable : %w", err)
	}
	db, err := store.Open(path)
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
	fmt.Fprint(out, "Nouveau mot de passe, visible à la saisie (Entrée pour en générer un) : ")
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	password := strings.TrimRight(line, "\r\n")
	generated := password == ""
	if generated {
		password = auth.NewToken()
	} else if !auth.ValidPassword(password) {
		return fmt.Errorf("mot de passe de %d caractères au moins", auth.MinPassword)
	}
	hash := auth.HashPassword(password)
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.SetPassword(tx, id, hash, ""); err != nil {
			return err
		}
		return store.AddAudit(tx, time.Now(), "console", "user.reset", email, "")
	})
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("le compte %q vient d'être supprimé", email)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\nMot de passe de %s remplacé.\n", email)
	if generated {
		fmt.Fprintf(out, "Mot de passe : %s\n", password)
	}
	return nil
}
