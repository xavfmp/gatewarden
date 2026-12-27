package store

import (
	"context"
	"database/sql"
	"time"
)

// Monitoring est l'accès des outils de supervision.
type Monitoring struct {
	TokenHash string    // empreinte de leur jeton ; vide : accès fermé
	Created   time.Time // du jeton ; nulle : aucun
}

// Monitoring renvoie l'accès des outils de supervision.
func (s *Store) Monitoring(ctx context.Context) (m Monitoring, err error) {
	var created int64
	err = s.db.QueryRowContext(ctx, "SELECT token_hash, created FROM monitoring").Scan(&m.TokenHash, &created)
	m.Created = instant(created)
	return m, err
}

// SetMonitoring remplace le jeton, dont l'ancien ne vaut plus rien. Une valeur nulle ferme
// l'accès.
func SetMonitoring(tx *sql.Tx, m Monitoring) error {
	_, err := tx.Exec("UPDATE monitoring SET token_hash = ?, created = ?", m.TokenHash, unix(m.Created))
	return err
}
