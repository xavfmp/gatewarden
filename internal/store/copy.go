package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// clearSessions ferme toutes les sessions et annule les invitations.
const clearSessions = `DELETE FROM sessions; DELETE FROM member_sites; DELETE FROM member_sessions; DELETE FROM member_invites`

// ClearSessions déconnecte tout le monde, administrateurs et membres.
func ClearSessions(tx *sql.Tx) error {
	_, err := tx.Exec(clearSessions)
	return err
}

// CopyTo écrit dans path, qui ne doit pas exister, une copie cohérente de la base
// prise en marche, sans les sessions ni les invitations : une sauvegarde ne doit connecter
// personne. Les alertes en cours n'y sont pas non plus : restaurée des semaines plus tard,
// elle annoncerait la fin de problèmes oubliés.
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
	// secure_delete remplace les lignes effacées par des zéros. Un VACUUM ferait
	// de même, mais en passant par une copie en clair dans /var/tmp.
	_, err = db.ExecContext(ctx, "PRAGMA secure_delete=ON;"+clearSessions+"; DELETE FROM alerts WHERE ended = 0")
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

// MachineError dit si err vient de la machine (disque plein, droits, annulation)
// plutôt que du contenu de la base.
func MachineError(err error) bool {
	var file *fs.PathError
	if errors.As(err, &file) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var e *sqlite.Error
	if !errors.As(err, &e) {
		return false
	}
	switch e.Code() & 0xff { // le reste précise la cause
	case sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_READONLY,
		sqlite3.SQLITE_PERM, sqlite3.SQLITE_NOMEM, sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED:
		return true
	}
	return false
}

// DamagedError dit si err vient d'un fichier qui n'est pas, ou plus, une base saine.
func DamagedError(err error) bool {
	var e *sqlite.Error
	return errors.As(err, &e) && (e.Code()&0xff == sqlite3.SQLITE_CORRUPT || e.Code()&0xff == sqlite3.SQLITE_NOTADB)
}
