// Package store conserve dans SQLite tout l'état de Gatewarden. Cette base est la
// source de vérité : la configuration de Caddy en est reconstruite.
package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"net/url"

	_ "modernc.org/sqlite" // pilote SQLite en Go pur (pas de cgo)
)

//go:embed migrations/*.sql
var embedded embed.FS

// Store est la base ouverte.
type Store struct {
	db *sql.DB
}

// Open ouvre (ou crée) la base path et la met au schéma courant.
func Open(path string) (*Store, error) {
	files, err := fs.Sub(embedded, "migrations")
	if err != nil {
		return nil, err
	}
	return openWith(path, files)
}

// openWith est Open avec un jeu de migrations donné, pour les tests.
func openWith(path string, migrations fs.FS) (*Store, error) {
	// Les transactions prennent le verrou d'écriture dès le début (_txlock) :
	// deux écritures concurrentes attendent au lieu d'échouer.
	q := url.Values{"_txlock": {"immediate"}}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	if err := migrate(db, path, migrations); err != nil {
		db.Close()
		return nil, fmt.Errorf("base %s : %w", path, err)
	}
	// WAL : les lectures ne bloquent pas l'écriture. Activé après les migrations,
	// pour ne rien écrire dans une base qu'on refuse d'ouvrir.
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close ferme la base.
func (s *Store) Close() error { return s.db.Close() }

// Tx exécute fn dans une transaction : validée si fn réussit, annulée sinon.
func (s *Store) Tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // sans effet après Commit
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
