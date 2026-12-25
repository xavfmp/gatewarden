package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"
)

// Destinations des sauvegardes automatiques, dans l'ordre où l'interface les montre.
const (
	BackupFolder = "folder"
	BackupSFTP   = "sftp"
	BackupS3     = "s3"
	BackupWebDAV = "webdav"
)

// BackupDestinations les énumère.
var BackupDestinations = []string{BackupFolder, BackupSFTP, BackupS3, BackupWebDAV}

// BackupKeep dit combien de copies garder : la dernière de chacun des Days derniers jours,
// Weeks dernières semaines et Months derniers mois qui en ont une.
type BackupKeep struct {
	All    bool `json:"all"` // ne rien effacer
	Days   int  `json:"days"`
	Weeks  int  `json:"weeks"`
	Months int  `json:"months"`
}

// BackupToFolder règle la copie dans le dossier monté du conteneur.
type BackupToFolder struct {
	Enabled bool `json:"enabled"`
}

// BackupToSFTP règle la copie vers un serveur SSH.
type BackupToSFTP struct {
	Enabled bool   `json:"enabled"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	Dir     string `json:"dir"`
	HostKey string `json:"hostKey"` // clé publique acceptée, au format de known_hosts sans le nom
}

// BackupToS3 règle la copie vers un stockage compatible S3.
type BackupToS3 struct {
	Enabled   bool   `json:"enabled"`
	Endpoint  string `json:"endpoint"` // https://s3.gra.io.cloud.ovh.net
	Region    string `json:"region"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix"` // dossier dans le bucket ; vide : la racine
	AccessKey string `json:"accessKey"`
}

// BackupToWebDAV règle la copie vers un dossier WebDAV.
type BackupToWebDAV struct {
	Enabled  bool   `json:"enabled"`
	URL      string `json:"url"`
	Username string `json:"username"`
}

// BackupSecrets rassemble ce qui ne doit ressortir ni de l'API, ni des journaux.
type BackupSecrets struct {
	Passphrase string `json:"passphrase,omitempty"` // chiffre toutes les copies
	SSHKey     string `json:"sshKey,omitempty"`     // clé privée de Gatewarden, PEM
	S3Secret   string `json:"s3Secret,omitempty"`
	WebDAV     string `json:"webdav,omitempty"` // mot de passe
}

// AutoBackup règle les sauvegardes automatiques. Elles ont lieu dès qu'une destination est
// activée.
type AutoBackup struct {
	Hour         int            `json:"hour"` // 0 à 23, à l'heure de Zone
	Zone         string         `json:"zone"`
	Keep         BackupKeep     `json:"keep"`
	Folder       BackupToFolder `json:"folder"`
	SFTP         BackupToSFTP   `json:"sftp"`
	S3           BackupToS3     `json:"s3"`
	WebDAV       BackupToWebDAV `json:"webdav"`
	Secrets      BackupSecrets  `json:"-"`
	Installation string         `json:"-"`
	Version      int            `json:"version"`
}

// Enabled renvoie les destinations activées.
func (a AutoBackup) Enabled() (list []string) {
	on := map[string]bool{BackupFolder: a.Folder.Enabled, BackupSFTP: a.SFTP.Enabled, BackupS3: a.S3.Enabled, BackupWebDAV: a.WebDAV.Enabled}
	for _, name := range BackupDestinations {
		if on[name] {
			list = append(list, name)
		}
	}
	return list
}

// BackupState dit où en est une destination activée. Les heures nulles : jamais.
type BackupState struct {
	Token   int64 // distingue deux adresses successives de la destination
	Since   time.Time
	OKAt    time.Time
	OKName  string
	OKSize  int64
	TriedAt time.Time
	Code    string // cause de l'échec du dernier essai ; vide : réussi
	Warning string // copie faite, mais les anciennes n'ont pas pu être triées
}

// queryer est une base ou une transaction.
type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// AutoBackup renvoie les réglages, secrets compris.
func (s *Store) AutoBackup(ctx context.Context) (AutoBackup, error) { return autoBackup(ctx, s.db) }

// AutoBackupIn est AutoBackup dans une transaction.
func AutoBackupIn(ctx context.Context, tx *sql.Tx) (AutoBackup, error) { return autoBackup(ctx, tx) }

func autoBackup(ctx context.Context, q queryer) (a AutoBackup, err error) {
	var config, secrets string
	if err := q.QueryRowContext(ctx, "SELECT config, secrets, installation, version FROM auto_backup").
		Scan(&config, &secrets, &a.Installation, &a.Version); err != nil {
		return a, err
	}
	version := a.Version // config contient l'ancien numéro
	if err := json.Unmarshal([]byte(config), &a); err != nil {
		return a, err
	}
	a.Version = version
	return a, json.Unmarshal([]byte(secrets), &a.Secrets)
}

// SaveAutoBackup remplace les réglages si a.Version est la version enregistrée. L'état des
// destinations de moved, dont l'adresse a changé, repart de zéro, comme celui des nouvelles.
func SaveAutoBackup(tx *sql.Tx, a *AutoBackup, moved []string, now time.Time) error {
	config, err := json.Marshal(a)
	if err != nil {
		return err
	}
	secrets, err := json.Marshal(a.Secrets)
	if err != nil {
		return err
	}
	res, err := tx.Exec("UPDATE auto_backup SET config=?, secrets=?, version=version+1 WHERE version=?", string(config), string(secrets), a.Version)
	if err != nil {
		return err
	}
	if err := versioned(tx, res, "auto_backup", 1); err != nil {
		return err
	}
	a.Version++
	enabled := a.Enabled()
	for _, name := range BackupDestinations {
		if !slices.Contains(enabled, name) || slices.Contains(moved, name) {
			if _, err := tx.Exec("DELETE FROM backup_state WHERE destination=?", name); err != nil {
				return err
			}
		}
	}
	for _, name := range enabled {
		if _, err := tx.Exec("INSERT OR IGNORE INTO backup_state (destination, since) VALUES (?,?)", name, now.Unix()); err != nil {
			return err
		}
	}
	return nil
}

// SetBackupKey remplace la clé SSH de Gatewarden, sans toucher au reste.
func SetBackupKey(tx *sql.Tx, key string) error {
	_, err := tx.Exec("UPDATE auto_backup SET secrets=json_set(secrets, '$.sshKey', ?)", key)
	return err
}

// NewInstallation change le nom sous lequel les copies sont rangées : une base restaurée
// ne doit pas effacer celles de la machine d'où elle vient.
func NewInstallation(tx *sql.Tx) error {
	_, err := tx.Exec("UPDATE auto_backup SET installation=lower(hex(randomblob(4)))")
	return err
}

// BackupStates renvoie l'état des destinations activées, par nom.
func (s *Store) BackupStates(ctx context.Context) (map[string]BackupState, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT destination, token, since, ok_at, ok_name, ok_size, tried_at, code, warning FROM backup_state")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]BackupState{}
	for rows.Next() {
		var name string
		var b BackupState
		var since, ok, tried int64
		if err := rows.Scan(&name, &b.Token, &since, &ok, &b.OKName, &b.OKSize, &tried, &b.Code, &b.Warning); err != nil {
			return nil, err
		}
		b.Since, b.OKAt, b.TriedAt = moment(since), moment(ok), moment(tried)
		out[name] = b
	}
	return out, rows.Err()
}

// moment est l'inverse de unix.
func moment(seconds int64) time.Time {
	if seconds == 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0)
}

// BackupDone note une copie réussie. Sans effet si la destination a été retirée, ou a changé
// d'adresse, depuis que token a été lu.
func (s *Store) BackupDone(ctx context.Context, destination string, token int64, name string, size int64, warning string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE backup_state SET ok_at=?, ok_name=?, ok_size=?, tried_at=?, code='', warning=? WHERE destination=? AND token=?",
		at.Unix(), name, size, at.Unix(), warning, destination, token)
	return err
}

// BackupFailed note un échec et sa cause, à la même condition.
func (s *Store) BackupFailed(ctx context.Context, destination string, token int64, code string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE backup_state SET tried_at=?, code=? WHERE destination=? AND token=?", at.Unix(), code, destination, token)
	return err
}
