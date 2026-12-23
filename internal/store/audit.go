package store

import (
	"context"
	"database/sql"
	"time"
)

// AuditEntry dit qui a fait quoi, et quand.
type AuditEntry struct {
	At     int64  `json:"at"` // secondes Unix
	User   string `json:"user"`
	Action string `json:"action"` // clé de traduction, ex. host.create
	Object string `json:"object"`
	Detail string `json:"detail"`
}

// AddAudit ajoute une entrée dans la transaction du changement qu'elle décrit.
func AddAudit(tx *sql.Tx, at time.Time, user, action, object, detail string) error {
	_, err := tx.Exec("INSERT INTO audit (at, user_email, action, object, detail) VALUES (?,?,?,?,?)",
		at.Unix(), user, action, object, detail)
	return err
}

// ListAudit renvoie les limit entrées les plus récentes.
func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT at, user_email, action, object, detail FROM audit ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.At, &e.User, &e.Action, &e.Object, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
