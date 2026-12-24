package store

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestCopyTo : la copie garde les comptes, mais aucune trace des sessions, même
// effacées ; elle est privée.
func TestCopyTo(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o022))
	dir := t.TempDir()
	s := open(t, filepath.Join(dir, "gw.db"))
	now := time.Unix(1000, 0)
	err := s.Tx(t.Context(), func(tx *sql.Tx) error {
		if err := CreateFirstUser(tx, "a@b.fr", "x"); err != nil {
			return err
		}
		return CreateSession(tx, "empreinte-de-session", 1, "jeton-csrf", now, now.Add(time.Hour))
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "copie.db")
	if err := s.CopyTo(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info, err)
	}
	data, _ := os.ReadFile(path)
	if bytes.Contains(data, []byte("empreinte-de-session")) || !bytes.Contains(data, []byte("a@b.fr")) {
		t.Fatal("contenu inattendu")
	}
	if _, err := s.Session(t.Context(), "empreinte-de-session", now); err != nil {
		t.Fatal("session d'origine fermée", err)
	}
	c := open(t, path)
	if err := c.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// TestCheckNeedsAccount : une base sans compte ne se restaure pas.
func TestCheckNeedsAccount(t *testing.T) {
	if err := open(t, filepath.Join(t.TempDir(), "gw.db")).Check(t.Context()); err == nil {
		t.Fatal("acceptée")
	}
}
