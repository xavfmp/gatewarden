package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

// open ouvre une base et la ferme en fin de test.
func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// version lit la version du schéma.
func version(t *testing.T, s *Store) (v int) {
	t.Helper()
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestOpenCreatesSchema : une base neuve reçoit le schéma courant.
func TestOpenCreatesSchema(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	if v := version(t, s); v != 1 {
		t.Fatalf("version %d", v)
	}
	for _, table := range []string{"hosts", "host_domains", "users", "sessions", "audit"} {
		if _, err := s.db.Exec("SELECT * FROM " + table); err != nil {
			t.Error(err)
		}
	}
}

// TestReopenKeepsData : rouvrir ne perd rien et ne sauvegarde pas inutilement.
func TestReopenKeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	s := open(t, path)
	err := s.Tx(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO users(email,password_hash) VALUES('a@b.fr','x')")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, path)
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM users").Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d comptes, %v", n, err)
	}
	if m, _ := filepath.Glob(path + "*.bak"); len(m) != 0 {
		t.Fatalf("sauvegarde inattendue : %v", m)
	}
}

// migrations construit un jeu de migrations de test.
func migrations(files ...string) fstest.MapFS {
	m := fstest.MapFS{}
	for i, sqlText := range files {
		m[[]string{"0001_a.sql", "0002_b.sql"}[i]] = &fstest.MapFile{Data: []byte(sqlText)}
	}
	return m
}

// TestMigrationBacksUpFirst : avant de migrer une base existante, elle est copiée.
func TestMigrationBacksUpFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	s, err := openWith(path, migrations("CREATE TABLE a(x)"))
	if err != nil {
		t.Fatal(err)
	}
	s.db.Exec("INSERT INTO a VALUES(42)")
	s.Close()
	s, err = openWith(path, migrations("CREATE TABLE a(x)", "DELETE FROM a"))
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	bak, err := sql.Open("sqlite", path+".v1.bak")
	if err != nil {
		t.Fatal(err)
	}
	defer bak.Close()
	var x int
	if err := bak.QueryRow("SELECT x FROM a").Scan(&x); err != nil || x != 42 {
		t.Fatalf("sauvegarde : %d, %v", x, err)
	}
}

// TestRefusesNewerSchema : une base plus récente que le programme n'est pas touchée.
func TestRefusesNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	before, _ := os.ReadFile(path)
	if s, err := Open(path); err == nil {
		s.Close()
		t.Fatal("base plus récente acceptée")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("la base a été modifiée")
	}
}

// TestFailedMigrationLeavesVersion : une migration fautive est annulée en entier.
func TestFailedMigrationLeavesVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	s, err := openWith(path, migrations("CREATE TABLE a(x)"))
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := openWith(path, migrations("CREATE TABLE a(x)", "CREATE TABLE b(y); PAS DU SQL")); err == nil {
		t.Fatal("migration fautive acceptée")
	}
	s, err = openWith(path, migrations("CREATE TABLE a(x)"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.db.Exec("SELECT * FROM b"); err == nil || version(t, s) != 1 {
		t.Fatal("la migration n'a pas été annulée")
	}
}
