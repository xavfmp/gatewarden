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
	UserID int64
	Email  string
	CSRF   string
	// SecondFactor dit si le compte a la double authentification, Required si elle est
	// exigée de tous, et RecoveryCodes combien de codes de secours lui restent.
	SecondFactor  bool
	Required      bool
	RecoveryCodes int
}

// MustEnroll dit si le compte doit activer la double authentification avant tout le reste.
func (s Session) MustEnroll() bool { return s.Required && !s.SecondFactor }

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

// ErrPasswordChanged : le mot de passe a changé depuis sa vérification.
var ErrPasswordChanged = errors.New("mot de passe modifié entre-temps")

// PasswordUnchanged vérifie, dans la transaction qui va s'y fier, que
// l'empreinte vérifiée plus tôt est toujours celle du compte : la vérification
// est lente et se fait hors transaction.
func PasswordUnchanged(tx *sql.Tx, userID int64, hash string) error {
	var current string
	err := tx.QueryRow("SELECT password_hash FROM users WHERE id=?", userID).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && current != hash) {
		return ErrPasswordChanged
	}
	return err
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
		SELECT u.id, u.email, s.csrf, f.user_id IS NOT NULL, a.require_second_factor,
			(SELECT count(*) FROM recovery_codes r WHERE r.user_id = u.id)
		FROM sessions s JOIN users u ON u.id = s.user_id JOIN admin_settings a
		LEFT JOIN second_factor f ON f.user_id = u.id
		WHERE s.token_hash=? AND s.expires_at > ?`, tokenHash, now.Unix()).
		Scan(&out.UserID, &out.Email, &out.CSRF, &out.SecondFactor, &out.Required, &out.RecoveryCodes)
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
// de keepTokenHash (vide : toutes). ErrNotFound si le compte n'existe plus.
func SetPassword(tx *sql.Tx, userID int64, hash, keepTokenHash string) error {
	res, err := tx.Exec("UPDATE users SET password_hash=? WHERE id=?", hash, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmpErr(err, ErrNotFound)
	}
	return closeSessions(tx, userID, keepTokenHash)
}

// Erreurs de gestion des comptes.
var (
	ErrEmailTaken    = errors.New("adresse déjà utilisée")
	ErrSelfDelete    = errors.New("on ne supprime pas son propre compte")
	ErrLastAdmin     = errors.New("dernier compte")
	ErrRequesterGone = errors.New("le compte demandeur n'existe plus")
)

// User est un compte d'administration ; tous ont les mêmes droits.
type User struct {
	ID           int64  `json:"id"`
	Email        string `json:"email"`
	SecondFactor bool   `json:"secondFactor"`
}

// ListUsers renvoie les comptes, du plus ancien au plus récent.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, email, EXISTS (SELECT 1 FROM second_factor WHERE user_id=users.id) FROM users ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Email, &u.SecondFactor); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CreateUser ajoute un compte, ou renvoie ErrEmailTaken.
func CreateUser(tx *sql.Tx, email, passwordHash string) (User, error) {
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM users WHERE email=?", email).Scan(&n); err != nil {
		return User{}, err
	}
	if n > 0 {
		return User{}, ErrEmailTaken
	}
	res, err := tx.Exec("INSERT INTO users (email, password_hash) VALUES (?,?)", email, passwordHash)
	if err != nil {
		return User{}, err
	}
	id, err := res.LastInsertId()
	return User{ID: id, Email: email}, err
}

// DeleteUser supprime le compte id à la demande de requester, et ses sessions.
// Les contrôles se font dans la transaction : deux administrateurs qui se
// suppriment en même temps n'y parviennent pas tous les deux.
func DeleteUser(tx *sql.Tx, id int64, requester string) (email string, err error) {
	var exists, total int
	if err := tx.QueryRow("SELECT count(*) FROM users WHERE email=?", requester).Scan(&exists); err != nil {
		return "", err
	}
	if exists == 0 {
		return "", ErrRequesterGone
	}
	err = tx.QueryRow("SELECT email FROM users WHERE id=?", id).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if email == requester {
		return "", ErrSelfDelete
	}
	if err := tx.QueryRow("SELECT count(*) FROM users").Scan(&total); err != nil {
		return "", err
	}
	if total <= 1 {
		return "", ErrLastAdmin
	}
	_, err = tx.Exec("DELETE FROM users WHERE id=?", id)
	return email, err
}
