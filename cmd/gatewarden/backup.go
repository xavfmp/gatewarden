package main

import (
	"bufio"
	"bytes"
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
	"gatewarden/internal/backup"
	"gatewarden/internal/settings"
	"gatewarden/internal/store"
	"gatewarden/internal/version"
)

// runBackup écrit une sauvegarde sur out : « gatewarden backup ». La phrase
// secrète est la première ligne de in : en argument, elle se lirait dans la liste
// des processus. Le serveur peut rester en marche.
func runBackup(args []string, in io.Reader, out, notes io.Writer, getenv func(string) string) error {
	if len(args) != 0 {
		return errors.New("usage : gatewarden backup < phrase-secrète > fichier.age")
	}
	if f, ok := out.(*os.File); ok {
		if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			return errors.New("la sauvegarde ne s'affiche pas : redirigez la sortie vers un fichier")
		}
	}
	cfg, err := settings.Load(getenv)
	if err != nil {
		return err
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	passphrase := strings.TrimRight(line, "\r\n")
	if !auth.ValidPassword(passphrase) {
		return fmt.Errorf("phrase secrète de %d caractères au moins, sur la première ligne de l'entrée", auth.MinPassword)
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
	ctx, now := context.Background(), time.Now()
	// Rien ne sort avant la fin : un échec ne laisse pas un fichier à moitié écrit
	// qui aurait l'air d'une sauvegarde.
	var file bytes.Buffer
	if err := backup.Write(ctx, &file, db, cfg.DataDir, version.Version, passphrase, now); err != nil {
		return err
	}
	size := file.Len()
	if _, err := file.WriteTo(out); err != nil {
		return err
	}
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		return store.AddAudit(tx, now, "console", "backup.create", "gatewarden backup", "")
	})
	if err != nil {
		// Le fichier est complet : ne pas le faire passer pour un échec.
		fmt.Fprintf(notes, "sauvegarde non notée au journal : %v\n", err)
	}
	fmt.Fprintf(notes, "sauvegarde écrite : %d octets\n", size)
	return nil
}
