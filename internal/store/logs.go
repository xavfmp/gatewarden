package store

import (
	"context"
	"database/sql"

	"gatewarden/internal/host"
)

// LogSettings règle ce qui est gardé des requêtes reçues par les sites.
type LogSettings struct {
	Days    int  `json:"days"`    // jours gardés
	SizeMiB int  `json:"sizeMib"` // place occupée, au plus
	MaskIP  bool `json:"maskIp"`  // efface la fin des adresses avant de les écrire
	Version int  `json:"version"` // refuse d'écraser une modification plus récente
}

// Bornes des réglages. Les statistiques restent 13 mois : garder le détail plus
// longtemps qu'elles n'aurait pas de sens.
const (
	maxLogDays = 395
	minLogMiB  = 50
	maxLogMiB  = 100_000
)

// Validate renvoie les saisies refusées, au plus une par champ.
func (l LogSettings) Validate() []host.FieldError {
	var errs []host.FieldError
	if l.Days < 1 || l.Days > maxLogDays {
		errs = append(errs, host.FieldError{Field: "days", Code: "invalid_log_days"})
	}
	if l.SizeMiB < minLogMiB || l.SizeMiB > maxLogMiB {
		errs = append(errs, host.FieldError{Field: "sizeMib", Code: "invalid_log_size"})
	}
	return errs
}

// LogSettings renvoie les réglages du journal des requêtes.
func (s *Store) LogSettings(ctx context.Context) (out LogSettings, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT days, size_mib, mask_ip, version FROM log_settings").
		Scan(&out.Days, &out.SizeMiB, &out.MaskIP, &out.Version)
	return out, err
}

// SaveLogSettings remplace les réglages si l.Version est la version enregistrée.
func SaveLogSettings(tx *sql.Tx, l LogSettings) error {
	res, err := tx.Exec("UPDATE log_settings SET days=?, size_mib=?, mask_ip=?, version=version+1 WHERE version=?",
		l.Days, l.SizeMiB, l.MaskIP, l.Version)
	if err != nil {
		return err
	}
	return versioned(tx, res, "log_settings", 1)
}
