package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAutoBackup : réglages, secrets à part, et état de chaque destination.
func TestAutoBackup(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	now := time.Unix(1_800_000_000, 0)
	a, err := s.AutoBackup(t.Context())
	if err != nil || a.Hour != 3 || a.Keep != (BackupKeep{Days: 7, Weeks: 4, Months: 6}) || len(a.Installation) != 8 || a.Enabled() != nil {
		t.Fatal(a, err)
	}
	save := func(moved ...string) error {
		return s.Tx(t.Context(), func(tx *sql.Tx) error { return SaveAutoBackup(tx, &a, moved, now) })
	}
	a.SFTP = BackupToSFTP{Enabled: true, Host: "nas"}
	a.S3.Enabled = true
	a.Secrets.Passphrase = "phrase"
	if err := save(); err != nil {
		t.Fatal(err)
	}
	var config string
	s.db.QueryRow("SELECT config FROM auto_backup").Scan(&config)
	if got, _ := s.AutoBackup(t.Context()); got != a || strings.Contains(config, "phrase") {
		t.Fatal(got, config)
	}
	states, _ := s.BackupStates(t.Context())
	s.BackupDone(t.Context(), BackupSFTP, states[BackupSFTP].Token+1, "autre.age", 1, "", now) // d'une adresse d'avant
	if err := s.BackupDone(t.Context(), BackupSFTP, states[BackupSFTP].Token, "x.age", 12, "backup_keep", now); err != nil {
		t.Fatal(err)
	}
	s.BackupFailed(t.Context(), BackupS3, states[BackupS3].Token, "backup_auth", now)
	s.BackupFailed(t.Context(), BackupFolder, 0, "backup_full", now) // pas activée
	now = now.Add(time.Hour)
	a.Folder.Enabled = true
	if err := save(BackupS3); err != nil {
		t.Fatal(err)
	}
	got, _ := s.BackupStates(t.Context())
	if got[BackupSFTP].Token != states[BackupSFTP].Token || got[BackupS3].Token == states[BackupS3].Token {
		t.Fatal(got)
	}
	for name, b := range got {
		b.Token = 0
		got[name] = b
	}
	first := now.Add(-time.Hour)
	if len(got) != 3 || got[BackupSFTP] != (BackupState{Since: first, OKAt: first, OKName: "x.age", OKSize: 12, TriedAt: first, Warning: "backup_keep"}) ||
		got[BackupS3] != (BackupState{Since: now}) || got[BackupFolder] != (BackupState{Since: now}) {
		t.Fatal(got)
	}
	a.S3.Enabled = false
	stale := a
	stale.Version--
	if err := s.Tx(t.Context(), func(tx *sql.Tx) error { return SaveAutoBackup(tx, &stale, nil, now) }); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	save()
	if got, _ := s.BackupStates(t.Context()); len(got) != 2 {
		t.Fatal(got)
	}
	// La clé change seule, et l'installation à la restauration.
	s.Tx(t.Context(), func(tx *sql.Tx) error { return errors.Join(SetBackupKey(tx, "PEM"), NewInstallation(tx)) })
	if b, _ := s.AutoBackup(t.Context()); b.Secrets != (BackupSecrets{Passphrase: "phrase", SSHKey: "PEM"}) || b.Installation == a.Installation || b.Version != a.Version {
		t.Fatal(b)
	}
}
