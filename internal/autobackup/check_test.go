package autobackup

import (
	"fmt"
	"testing"

	"gatewarden/internal/store"
)

// TestCheck : chaque saisie refusée désigne son champ ; une destination éteinte ne compte pas.
func TestCheck(t *testing.T) {
	good := store.AutoBackup{Zone: "Europe/Paris", Hour: 3, Folder: store.BackupToFolder{Enabled: true},
		SFTP:    store.BackupToSFTP{Enabled: true, Host: "nas", Port: 22, User: "u"},
		S3:      store.BackupToS3{Enabled: true, Endpoint: "http://192.168.1.2:9000", Bucket: "b", AccessKey: "a"},
		WebDAV:  store.BackupToWebDAV{Enabled: true, URL: "https://cloud.fr/remote.php/dav/files/moi/copies", Username: "moi"},
		Secrets: store.BackupSecrets{Passphrase: "une phrase secrète", SSHKey: "x", S3Secret: "x", WebDAV: "x"}}
	if errs := Check(good); errs != nil {
		t.Fatal(errs)
	}
	for want, change := range map[string]func(*store.AutoBackup){
		"[{hour invalid}]":                  func(a *store.AutoBackup) { a.Hour = 24 },
		"[{zone invalid}]":                  func(a *store.AutoBackup) { a.Zone = "Mars" },
		"[{keep invalid_keep}]":             func(a *store.AutoBackup) { a.Keep.Days = -1 },
		"[{passphrase weak_passphrase}]":    func(a *store.AutoBackup) { a.Secrets.Passphrase = "court" },
		"[{sftp.host invalid_target}]":      func(a *store.AutoBackup) { a.SFTP.Host = "a b" },
		"[{sftp.user required}]":            func(a *store.AutoBackup) { a.SFTP.User = "" },
		"[{sftp.key backup_key_missing}]":   func(a *store.AutoBackup) { a.Secrets.SSHKey = "" },
		"[{s3.endpoint invalid_call_url}]":  func(a *store.AutoBackup) { a.S3.Endpoint = "https://s3.fr/b" },
		"[{s3.bucket invalid}]":             func(a *store.AutoBackup) { a.S3.Bucket = "a/b" },
		"[{s3.secret required}]":            func(a *store.AutoBackup) { a.Secrets.S3Secret = "" },
		"[{webdav.url invalid_https_url}]":  func(a *store.AutoBackup) { a.WebDAV.URL = "http://cloud.fr" },
		"[{webdav.url invalid_https_url}] ": func(a *store.AutoBackup) { a.WebDAV.URL = "https://moi:x@cloud.fr" },
		"[{webdav.password required}]":      func(a *store.AutoBackup) { a.Secrets.WebDAV = "" },
		"[]":                                func(a *store.AutoBackup) { a.S3 = store.BackupToS3{}; a.Secrets.S3Secret = "" },
	} {
		a := good
		change(&a)
		if got := fmt.Sprint(Check(a)); got != want && got+" " != want {
			t.Errorf("%s, attendu %s", got, want)
		}
	}
	if errs := CheckOne(store.AutoBackup{}, store.BackupS3); len(errs) != 4 {
		t.Error(errs)
	}
}
