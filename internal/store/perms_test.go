package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestFilesArePrivate : la base et ses fichiers annexes ne sont lisibles que par
// leur propriétaire, même créés auparavant avec des droits plus larges.
func TestFilesArePrivate(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o022))
	dir := t.TempDir()
	path := filepath.Join(dir, "gw.db")
	// Restes d'une version précédente.
	for _, name := range []string{path + ".v1.bak"} {
		if err := os.WriteFile(name, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	check := func() {
		t.Helper()
		files, _ := filepath.Glob(filepath.Join(dir, "gw.db*"))
		for _, f := range files {
			info, err := os.Stat(f)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s : %o", filepath.Base(f), info.Mode().Perm())
			}
		}
	}
	for range 2 {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		err = s.Tx(t.Context(), func(tx *sql.Tx) error {
			return AddAudit(tx, time.Unix(0, 0), "a", "b", "c", "")
		})
		if err != nil {
			t.Fatal(err)
		}
		check()
		s.Close()
		os.Chmod(path, 0o644) // comme une base créée par la 1A
	}
}
