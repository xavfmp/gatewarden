package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// Problem est un problème constaté.
type Problem struct {
	Kind    string `json:"kind"`    // voir alert.Kinds
	Subject string `json:"subject"` // site ou connecteur ; vide : Gatewarden lui-même
	Count   int    `json:"count"`   // erreurs, blocages ou Mio libres
	Detail  string `json:"detail"`  // précision, par un code traduit
}

// Alert est un problème qui a duré assez pour qu'on en parle.
type Alert struct {
	ID int64 // 0 : pas encore dans la base
	Problem
	Unstable bool      // il va et vient
	Since    time.Time // début
	Told     time.Time // dernier message ; nul : aucun
	Ended    time.Time // fin ; nulle : en cours
}

// AlertEmail règle l'envoi par e-mail.
type AlertEmail struct {
	Enabled  bool     `json:"enabled"`
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Security string   `json:"security"` // tls, starttls ou none
	Username string   `json:"username"` // vide : sans authentification
	From     string   `json:"from"`
	To       []string `json:"to"`
}

// AlertNtfy règle l'envoi par ntfy.
type AlertNtfy struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server"` // https://ntfy.sh, ou le sien
	Topic   string `json:"topic"`
}

// AlertCall est un appel à une adresse, elle-même secrète (voir AlertSecrets).
type AlertCall struct {
	Enabled bool `json:"enabled"`
}

// AlertSecrets rassemble ce qui ne doit ressortir ni de l'API, ni des journaux.
type AlertSecrets struct {
	Password      string `json:"password,omitempty"`      // du compte SMTP
	Token         string `json:"token,omitempty"`         // d'accès à ntfy
	WebhookURL    string `json:"webhookUrl,omitempty"`    // contient souvent un jeton
	Authorization string `json:"authorization,omitempty"` // en-tête envoyé au webhook
	HeartbeatURL  string `json:"heartbeatUrl,omitempty"`  // appelée tant que tout va
}

// AlertSettings règle les alertes.
type AlertSettings struct {
	Lang         string       `json:"lang"`         // langue des messages, fr ou en
	Zone         string       `json:"zone"`         // fuseau horaire des messages
	Off          []string     `json:"off"`          // sortes de problèmes ignorées
	IgnoredHosts []int64      `json:"ignoredHosts"` // sites dont la cible n'est pas surveillée
	WAFThreshold int          `json:"wafThreshold"` // blocages en 10 minutes
	Email        AlertEmail   `json:"email"`
	Ntfy         AlertNtfy    `json:"ntfy"`
	Webhook      AlertCall    `json:"webhook"`
	Heartbeat    AlertCall    `json:"heartbeat"`
	Secrets      AlertSecrets `json:"-"`
	Version      int          `json:"version"`
}

// AlertSettings renvoie les réglages des alertes, secrets compris.
func (s *Store) AlertSettings(ctx context.Context) (AlertSettings, error) {
	return alertSettings(s.db.QueryRowContext(ctx, selectAlertSettings))
}

// AlertSettingsIn est AlertSettings dans une transaction.
func AlertSettingsIn(ctx context.Context, tx *sql.Tx) (AlertSettings, error) {
	return alertSettings(tx.QueryRowContext(ctx, selectAlertSettings))
}

const selectAlertSettings = "SELECT config, secrets, version FROM alert_settings"

// alertSettings lit la seule ligne de réglages.
func alertSettings(row *sql.Row) (a AlertSettings, err error) {
	var config, secrets string
	var version int
	if err := row.Scan(&config, &secrets, &version); err != nil {
		return a, err
	}
	if err := json.Unmarshal([]byte(config), &a); err != nil {
		return a, err
	}
	if err := json.Unmarshal([]byte(secrets), &a.Secrets); err != nil {
		return a, err
	}
	a.Version = version
	a.fill()
	return a, nil
}

// fill remplace les listes absentes par des listes vides, pour le JSON de l'API.
func (a *AlertSettings) fill() {
	if a.Off == nil {
		a.Off = []string{}
	}
	if a.IgnoredHosts == nil {
		a.IgnoredHosts = []int64{}
	}
	if a.Email.To == nil {
		a.Email.To = []string{}
	}
}

// SaveAlertSettings remplace les réglages si a.Version est la version enregistrée.
func SaveAlertSettings(tx *sql.Tx, a *AlertSettings) error {
	a.fill()
	config, err := json.Marshal(a)
	if err != nil {
		return err
	}
	secrets, err := json.Marshal(a.Secrets)
	if err != nil {
		return err
	}
	res, err := tx.Exec("UPDATE alert_settings SET config=?, secrets=?, version=version+1 WHERE version=?", string(config), string(secrets), a.Version)
	if err != nil {
		return err
	}
	if err := versioned(tx, res, "alert_settings", 1); err != nil {
		return err
	}
	a.Version++
	return nil
}

// Limites de l'historique des alertes closes.
const (
	alertDays  = 90
	alertLines = 1000
)

// SaveAlerts enregistre l'ouverture ou la fin des alertes de list, donne leur numéro
// aux nouvelles, et oublie les plus anciennes. Told n'est pas écrit : voir AlertsTold.
func (s *Store) SaveAlerts(ctx context.Context, list []*Alert, now time.Time) error {
	ids := make([]int64, len(list)) // rendus une fois la transaction validée
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		for i, a := range list {
			if ids[i] = a.ID; a.ID != 0 {
				if _, err := tx.Exec("UPDATE alerts SET count=?, detail=?, ended=? WHERE id=?", a.Count, a.Detail, unix(a.Ended), a.ID); err != nil {
					return err
				}
				continue
			}
			res, err := tx.Exec("INSERT INTO alerts (kind, subject, count, detail, unstable, since, ended) VALUES (?,?,?,?,?,?,?)",
				a.Kind, a.Subject, a.Count, a.Detail, a.Unstable, unix(a.Since), unix(a.Ended))
			if err != nil {
				return err
			}
			if ids[i], err = res.LastInsertId(); err != nil {
				return err
			}
		}
		_, err := tx.Exec(`DELETE FROM alerts WHERE ended <> 0 AND (ended < ? OR id NOT IN
			(SELECT id FROM alerts WHERE ended <> 0 ORDER BY ended DESC, id DESC LIMIT ?))`, now.AddDate(0, 0, -alertDays).Unix(), alertLines)
		return err
	})
	if err != nil {
		return err
	}
	for i, a := range list {
		a.ID = ids[i]
	}
	return nil
}

// AlertsTold note qu'un message sur ces alertes est arrivé.
func (s *Store) AlertsTold(ctx context.Context, ids []int64, at time.Time) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.Exec("UPDATE alerts SET told=? WHERE id=?", at.Unix(), id); err != nil {
				return err
			}
		}
		return nil
	})
}

// OpenAlerts renvoie les alertes en cours, la plus ancienne d'abord.
func (s *Store) OpenAlerts(ctx context.Context) ([]Alert, error) {
	return s.alerts(ctx, "WHERE ended = 0 ORDER BY since, id")
}

// AlertHistory renvoie les limit dernières alertes closes, la plus récente d'abord.
func (s *Store) AlertHistory(ctx context.Context, limit int) ([]Alert, error) {
	return s.alerts(ctx, "WHERE ended <> 0 ORDER BY ended DESC, id DESC LIMIT ?", limit)
}

// alerts lit les alertes que désigne where.
func (s *Store) alerts(ctx context.Context, where string, args ...any) ([]Alert, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, kind, subject, count, detail, unstable, since, told, ended FROM alerts "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		var a Alert
		var since, told, ended int64
		if err := rows.Scan(&a.ID, &a.Kind, &a.Subject, &a.Count, &a.Detail, &a.Unstable, &since, &told, &ended); err != nil {
			return nil, err
		}
		a.Since, a.Told, a.Ended = instant(since), instant(told), instant(ended)
		out = append(out, a)
	}
	return out, rows.Err()
}

// unix renvoie t en secondes, 0 s'il est nul.
func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// instant est l'inverse de unix.
func instant(seconds int64) time.Time {
	if seconds == 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0)
}
