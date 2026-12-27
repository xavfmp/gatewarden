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
	"os"
	"path/filepath"
	"sync/atomic"

	_ "modernc.org/sqlite" // pilote SQLite en Go pur (pas de cgo)
)

//go:embed migrations/*.sql
var embedded embed.FS

// Store est la base ouverte.
type Store struct {
	db *sql.DB
	// generation compte les changements faits par ce processus.
	generation atomic.Uint64
}

// Generation change à chaque écriture, sauf la note d'une visite
// (TouchMemberSession). Ce qui a été lu après elle vaut tant qu'elle ne change pas.
func (s *Store) Generation() uint64 { return s.generation.Load() }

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
	db, err := OpenDB(path, migrations, true, "foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

// OpenDB ouvre (ou crée) la base SQLite path, réservée à son propriétaire, et y
// applique les migrations manquantes. Avec keepCopy, une base existante est copiée
// avant d'être modifiée. pragmas s'ajoutent à chaque connexion.
func OpenDB(path string, migrations fs.FS, keepCopy bool, pragmas ...string) (*sql.DB, error) {
	// Les transactions prennent le verrou d'écriture dès le début (_txlock) :
	// deux écritures concurrentes attendent au lieu d'échouer.
	q := url.Values{"_txlock": {"immediate"}}
	q.Add("_pragma", "busy_timeout(5000)")
	for _, p := range pragmas {
		q.Add("_pragma", p)
	}
	// Une base contient des secrets ou des données personnelles : elle est créée, ou
	// resserrée, avant que SQLite n'y touche. Les fichiers -wal et -shm héritent de
	// ses droits.
	if err := makePrivate(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	if err := migrate(db, path, migrations, keepCopy); err != nil {
		db.Close()
		return nil, fmt.Errorf("base %s : %w", path, err)
	}
	// WAL : les lectures ne bloquent pas l'écriture. Activé après les migrations,
	// pour ne rien écrire dans une base qu'on refuse d'ouvrir.
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// makePrivate crée path au besoin et limite à leur propriétaire la base et tous
// les fichiers qui en dérivent (journaux et copies de sauvegarde).
func makePrivate(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := private(path + suffix); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	backups, err := filepath.Glob(path + ".v*.bak")
	if err != nil {
		return err
	}
	for _, backup := range backups {
		if err := private(backup); err != nil {
			return err
		}
	}
	return nil
}

// private réserve path à son propriétaire. Un fichier qui l'est déjà n'est pas touché : s'il
// appartient à un autre utilisateur, le conteneur peut ne pas en avoir le droit.
func private(path string) error {
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() == 0o600 {
		return err
	}
	return os.Chmod(path, 0o600)
}

// Close ferme la base.
func (s *Store) Close() error { return s.db.Close() }

// Tx exécute fn dans une transaction : validée si fn réussit, annulée sinon.
func (s *Store) Tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer s.generation.Add(1) // après l'annulation ou la validation
	defer tx.Rollback()       // sans effet après Commit
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
