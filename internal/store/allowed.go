package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"gatewarden/internal/host"
)

// MaxAllowed borne la liste des adresses jamais bannies.
const MaxAllowed = 100

// Refus d'une adresse à ne jamais bannir.
var (
	ErrAddressTaken   = errors.New("adresse déjà autorisée")
	ErrTooManyAllowed = errors.New("trop d'adresses autorisées")
)

// Allowed renvoie les adresses jamais bannies, dans l'ordre d'ajout.
func (s *Store) Allowed(ctx context.Context) ([]host.AllowedAddress, error) {
	return queryAllowed(ctx, s.db)
}

// queryAllowed lit ces adresses.
func queryAllowed(ctx context.Context, q querier) ([]host.AllowedAddress, error) {
	rows, err := q.QueryContext(ctx, "SELECT id, address, note FROM crowdsec_allowed ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []host.AllowedAddress{}
	for rows.Next() {
		var a host.AllowedAddress
		if err := rows.Scan(&a.ID, &a.Address, &a.Note); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AddAllowed enregistre a et remplit son ID.
func AddAllowed(tx *sql.Tx, a *host.AllowedAddress) error {
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM crowdsec_allowed").Scan(&count); err != nil {
		return err
	}
	if count >= MaxAllowed {
		return ErrTooManyAllowed
	}
	res, err := tx.Exec("INSERT INTO crowdsec_allowed (address, note) VALUES (?, ?)", a.Address, a.Note)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrAddressTaken
		}
		return err
	}
	a.ID, err = res.LastInsertId()
	return err
}

// DeleteAllowed retire l'adresse id et la renvoie, ou ErrNotFound.
func DeleteAllowed(tx *sql.Tx, id int64) (a host.AllowedAddress, err error) {
	err = tx.QueryRow("DELETE FROM crowdsec_allowed WHERE id = ? RETURNING id, address, note", id).Scan(&a.ID, &a.Address, &a.Note)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return a, err
}
