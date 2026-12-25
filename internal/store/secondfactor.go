package store

import (
	"database/sql"
	"errors"
)

// Erreurs de la double authentification.
var (
	ErrFactorExists = errors.New("double authentification déjà active")
	ErrCodeInvalid  = errors.New("code de secours inconnu ou déjà employé")
)

// SecondFactor est la double authentification d'un compte.
type SecondFactor struct {
	Secret   string // clé des codes à six chiffres
	LastStep int64  // période du dernier code accepté
}

// SecondFactorIn renvoie la double authentification du compte userID, ou ErrNotFound s'il
// ne l'a pas. À lire dans la transaction qui l'emploie : deux demandes simultanées ne
// doivent pas accepter le même code.
func SecondFactorIn(tx *sql.Tx, userID int64) (f SecondFactor, err error) {
	err = tx.QueryRow("SELECT secret, last_step FROM second_factor WHERE user_id=?", userID).Scan(&f.Secret, &f.LastStep)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return f, err
}

// EnableSecondFactor l'active pour userID et ferme ses sessions, sauf celle de
// keepTokenHash : elles ont été ouvertes avec le mot de passe seul.
func EnableSecondFactor(tx *sql.Tx, userID int64, f SecondFactor, recovery []string, keepTokenHash string) error {
	if _, err := SecondFactorIn(tx, userID); err == nil {
		return ErrFactorExists
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	if _, err := tx.Exec("INSERT INTO second_factor (user_id, secret, last_step) VALUES (?,?,?)", userID, f.Secret, f.LastStep); err != nil {
		return err
	}
	if err := SetRecoveryCodes(tx, userID, recovery); err != nil {
		return err
	}
	return closeSessions(tx, userID, keepTokenHash)
}

// SetRecoveryCodes remplace les codes de secours de userID ; hashes sont leurs empreintes.
func SetRecoveryCodes(tx *sql.Tx, userID int64, hashes []string) error {
	if _, err := tx.Exec("DELETE FROM recovery_codes WHERE user_id=?", userID); err != nil {
		return err
	}
	for _, hash := range hashes {
		if _, err := tx.Exec("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?,?)", userID, hash); err != nil {
			return err
		}
	}
	return nil
}

// UseStep retient la période du code qui vient d'être accepté.
func UseStep(tx *sql.Tx, userID, step int64) error {
	_, err := tx.Exec("UPDATE second_factor SET last_step=? WHERE user_id=?", step, userID)
	return err
}

// UseRecoveryCode consomme un code de secours et dit combien il en reste, ou renvoie
// ErrCodeInvalid.
func UseRecoveryCode(tx *sql.Tx, userID int64, hash string) (left int, err error) {
	res, err := tx.Exec("DELETE FROM recovery_codes WHERE user_id=? AND code_hash=?", userID, hash)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return 0, cmpErr(err, ErrCodeInvalid)
	}
	err = tx.QueryRow("SELECT count(*) FROM recovery_codes WHERE user_id=?", userID).Scan(&left)
	return left, err
}

// DisableSecondFactor la retire à userID, codes de secours compris, et ferme ses sessions
// sauf celle de keepTokenHash. ErrNotFound s'il ne l'avait pas.
func DisableSecondFactor(tx *sql.Tx, userID int64, keepTokenHash string) error {
	res, err := tx.Exec("DELETE FROM second_factor WHERE user_id=?", userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmpErr(err, ErrNotFound)
	}
	return closeSessions(tx, userID, keepTokenHash)
}

// RequireSecondFactor l'exige, ou non, de tous les administrateurs.
func RequireSecondFactor(tx *sql.Tx, required bool) error {
	_, err := tx.Exec("UPDATE admin_settings SET require_second_factor=? WHERE id=1", required)
	return err
}

// closeSessions ferme les sessions de userID, sauf celle de keepTokenHash (vide : toutes).
func closeSessions(tx *sql.Tx, userID int64, keepTokenHash string) error {
	_, err := tx.Exec("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", userID, keepTokenHash)
	return err
}

// UserEmail renvoie l'adresse du compte userID, ou ErrNotFound.
func UserEmail(tx *sql.Tx, userID int64) (email string, err error) {
	err = tx.QueryRow("SELECT email FROM users WHERE id=?", userID).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return email, err
}
