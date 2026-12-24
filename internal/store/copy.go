package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
)

// CopyTo écrit dans path, qui ne doit pas exister, une copie cohérente de la base
// prise en marche, sans les sessions : une sauvegarde ne doit connecter personne.
func (s *Store) CopyTo(ctx context.Context, path string) error {
	// VACUUM INTO accepte un fichier vide ; créé ici, il est privé dès le départ.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		return fmt.Errorf("copie de la base : %w", err)
	}
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath())
	if err != nil {
		return err
	}
	// VACUUM réécrit le fichier : les lignes effacées n'y laissent pas de trace.
	_, err = db.ExecContext(ctx, "DELETE FROM sessions; VACUUM")
	return errors.Join(err, db.Close())
}

// Check vérifie qu'une base ouverte est saine et utilisable : sans compte,
// personne ne pourrait s'y connecter.
func (s *Store) Check(ctx context.Context) error {
	var result string
	if err := s.db.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("base abîmée : %s", result)
	}
	if has, err := s.HasUsers(ctx); err != nil || !has {
		return cmpErr(err, errors.New("base sans compte"))
	}
	return nil
}
