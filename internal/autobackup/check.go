package autobackup

import (
	"net/url"
	"strings"
	"time"
	_ "time/tzdata" // fuseaux horaires, quelle que soit l'image

	"gatewarden/internal/auth"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

const maxText = 1000

// validServer accepte l'adresse d'un serveur, sans identifiants dedans : ils finiraient
// dans les journaux.
func validServer(s, schemes string) bool {
	u, err := url.Parse(s)
	return err == nil && strings.Contains(schemes, "/"+u.Scheme+"/") && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && len(s) <= maxText
}

// plain dit si s tient sur une ligne et dans la limite.
func plain(s string) bool {
	return len(s) <= maxText && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 127 })
}

// Check renvoie les saisies refusées. Seules les destinations activées sont vérifiées.
func Check(a store.AutoBackup) []host.FieldError {
	var errs []host.FieldError
	add := func(field, code string) { errs = append(errs, host.FieldError{Field: field, Code: code}) }
	if a.Hour < 0 || a.Hour > 23 {
		add("hour", "invalid")
	}
	if _, err := time.LoadLocation(a.Zone); err != nil || a.Zone == "Local" {
		add("zone", "invalid")
	}
	if k := a.Keep; k.Days < 0 || k.Days > 366 || k.Weeks < 0 || k.Weeks > 520 || k.Months < 0 || k.Months > 120 {
		add("keep", "invalid_keep")
	}
	if len(a.Enabled()) > 0 && !auth.ValidPassword(a.Secrets.Passphrase) {
		add("passphrase", "weak_passphrase")
	}
	return append(errs, checkDestinations(a)...)
}

// checkDestinations vérifie les destinations activées seules.
func checkDestinations(a store.AutoBackup) []host.FieldError {
	var errs []host.FieldError
	add := func(field, code string) { errs = append(errs, host.FieldError{Field: field, Code: code}) }
	// needed exige un texte simple et non vide.
	needed := func(field, value string) {
		switch {
		case value == "":
			add(field, "required")
		case !plain(value):
			add(field, "invalid")
		}
	}
	if s := a.SFTP; s.Enabled {
		if !host.ValidTarget(s.Host) {
			add("sftp.host", "invalid_target")
		}
		if s.Port < 1 || s.Port > 65535 {
			add("sftp.port", "invalid_port")
		}
		needed("sftp.user", s.User)
		if !plain(s.Dir) {
			add("sftp.dir", "invalid")
		}
		if a.Secrets.SSHKey == "" {
			add("sftp.key", "backup_key_missing")
		}
	}
	if b := a.S3; b.Enabled {
		if u, err := url.Parse(b.Endpoint); err != nil || !validServer(b.Endpoint, "/http/https/") || strings.Trim(u.Path, "/") != "" {
			add("s3.endpoint", "invalid_call_url")
		}
		needed("s3.bucket", b.Bucket)
		if strings.Contains(b.Bucket, "/") {
			add("s3.bucket", "invalid")
		}
		if !plain(b.Region) {
			add("s3.region", "invalid")
		}
		if !plain(b.Prefix) {
			add("s3.prefix", "invalid")
		}
		needed("s3.accessKey", b.AccessKey)
		needed("s3.secret", a.Secrets.S3Secret)
	}
	if d := a.WebDAV; d.Enabled {
		if !validServer(d.URL, "/https/") { // le mot de passe y circule
			add("webdav.url", "invalid_https_url")
		}
		if !plain(d.Username) {
			add("webdav.username", "invalid")
		}
		if d.Username != "" {
			needed("webdav.password", a.Secrets.WebDAV)
		}
	}
	return errs
}

// CheckOne vérifie la seule destination name, activée ou non.
func CheckOne(a store.AutoBackup, name string) []host.FieldError {
	a.Folder.Enabled, a.SFTP.Enabled = false, name == store.BackupSFTP
	a.S3.Enabled, a.WebDAV.Enabled = name == store.BackupS3, name == store.BackupWebDAV
	return checkDestinations(a)
}
