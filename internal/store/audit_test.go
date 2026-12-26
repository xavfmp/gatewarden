package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// TestNegativeVersion : une base au numéro de version impossible est une erreur, pas une
// panique (audit de sécurité de la 0.9.2).
func TestNegativeVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA user_version=-1"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if s, err := Open(path); err == nil {
		s.Close()
		t.Error("base acceptée")
	}
}
