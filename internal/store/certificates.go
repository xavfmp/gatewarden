package store

import (
	"context"
	"database/sql"
	"errors"
)

// Erreurs des certificats importés.
var (
	ErrCertificateInUse = errors.New("certificat utilisé par un hôte")
	ErrNoCertificate    = errors.New("certificat inconnu")
)

// Certificate est un certificat importé. KeyPEM est secret : il ne doit jamais
// sortir par l'API.
type Certificate struct {
	ID      int64
	Name    string
	CertPEM string
	KeyPEM  string
}

// CertificateIn renvoie le certificat id vu par la transaction, ou ErrNotFound.
func CertificateIn(ctx context.Context, tx *sql.Tx, id int64) (Certificate, error) {
	all, err := queryCertificates(ctx, tx)
	if err != nil {
		return Certificate{}, err
	}
	for _, c := range all {
		if c.ID == id {
			return c, nil
		}
	}
	return Certificate{}, ErrNotFound
}

// queryCertificates lit les certificats, du plus ancien au plus récent.
func queryCertificates(ctx context.Context, q querier) ([]Certificate, error) {
	rows, err := q.QueryContext(ctx, "SELECT id, name, cert_pem, key_pem FROM certificates ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Certificate{}
	for rows.Next() {
		var c Certificate
		if err := rows.Scan(&c.ID, &c.Name, &c.CertPEM, &c.KeyPEM); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SaveCertificate crée le certificat (ID nul) ou le remplace. Renvoie
// ErrNameTaken ou ErrNotFound.
func SaveCertificate(tx *sql.Tx, c *Certificate) error {
	var taken int
	if err := tx.QueryRow("SELECT count(*) FROM certificates WHERE name=? AND id<>?", c.Name, c.ID).Scan(&taken); err != nil {
		return err
	}
	if taken > 0 {
		return ErrNameTaken
	}
	if c.ID == 0 {
		res, err := tx.Exec("INSERT INTO certificates (name, cert_pem, key_pem) VALUES (?,?,?)", c.Name, c.CertPEM, c.KeyPEM)
		if err != nil {
			return err
		}
		c.ID, err = res.LastInsertId()
		return err
	}
	res, err := tx.Exec("UPDATE certificates SET name=?, cert_pem=?, key_pem=? WHERE id=?", c.Name, c.CertPEM, c.KeyPEM, c.ID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmpErr(err, ErrNotFound)
	}
	return nil
}

// DeleteCertificate supprime un certificat qu'aucun hôte n'utilise, même
// désactivé.
func DeleteCertificate(tx *sql.Tx, id int64) error {
	var used int
	if err := tx.QueryRow("SELECT count(*) FROM hosts WHERE certificate_id=?", id).Scan(&used); err != nil {
		return err
	}
	if used > 0 {
		return ErrCertificateInUse
	}
	res, err := tx.Exec("DELETE FROM certificates WHERE id=?", id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmpErr(err, ErrNotFound)
	}
	return nil
}

// checkCertificate vérifie que le certificat désigné par un hôte existe.
func checkCertificate(tx *sql.Tx, id *int64) error {
	if id == nil {
		return nil
	}
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM certificates WHERE id=?", *id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrNoCertificate
	}
	return nil
}
