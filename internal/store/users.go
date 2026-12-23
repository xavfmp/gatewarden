package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ErrSetupDone signale qu'un compte existe déjà.
var ErrSetupDone = errors.New("initialisation déjà faite")

// Session est une connexion ouverte.
type Session struct {
	Email string
	CSRF  string
}

// HasUsers dit si un compte existe.
func (s *Store) HasUsers(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&n)
	return n > 0, err
}

// CreateFirstUser crée le premier compte, ou renvoie ErrSetupDone. La
// transaction tient le verrou d'écriture : deux appels ne créent pas deux comptes.
func CreateFirstUser(tx *sql.Tx, email, passwordHash string) error {
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM users").Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrSetupDone
	}
	_, err := tx.Exec("INSERT INTO users (email, password_hash) VALUES (?,?)", email, passwordHash)
	return err
}

// Credentials renvoie l'identifiant et l'empreinte du compte email, ou ErrNotFound.
func (s *Store) Credentials(ctx context.Context, email string) (id int64, hash string, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT id, password_hash FROM users WHERE email=?", email).Scan(&id, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return id, hash, err
}

// CreateSession ouvre une session et supprime les sessions expirées.
func CreateSession(tx *sql.Tx, tokenHash string, userID int64, csrf string, now, expires time.Time) error {
	if _, err := tx.Exec("DELETE FROM sessions WHERE expires_at <= ?", now.Unix()); err != nil {
		return err
	}
	_, err := tx.Exec("INSERT INTO sessions (token_hash, user_id, csrf, expires_at) VALUES (?,?,?,?)",
		tokenHash, userID, csrf, expires.Unix())
	return err
}

// Session renvoie la session valide à now, ou ErrNotFound.
func (s *Store) Session(ctx context.Context, tokenHash string, now time.Time) (Session, error) {
	var out Session
	err := s.db.QueryRowContext(ctx, `
		SELECT u.email, s.csrf FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash=? AND s.expires_at > ?`, tokenHash, now.Unix()).Scan(&out.Email, &out.CSRF)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return out, err
}

// DeleteSession ferme une session.
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE token_hash=?", tokenHash)
	return err
}

// SetPassword remplace l'empreinte du compte et ferme ses sessions, sauf celle
// de keepTokenHash (vide : toutes).
func SetPassword(tx *sql.Tx, userID int64, hash, keepTokenHash string) error {
	if _, err := tx.Exec("UPDATE users SET password_hash=? WHERE id=?", hash, userID); err != nil {
		return err
	}
	_, err := tx.Exec("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", userID, keepTokenHash)
	return err
}
