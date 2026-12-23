package main

import (
	"database/sql"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

// account prépare une base avec un compte et une session ouverte, et la garde
// ouverte comme le ferait le serveur.
func account(t *testing.T) (*store.Store, func(string) string) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "gatewarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	err = db.Tx(t.Context(), func(tx *sql.Tx) error {
		if err := store.CreateFirstUser(tx, "a@b.fr", auth.HashPassword("ancien mot de passe")); err != nil {
			return err
		}
		return store.CreateSession(tx, "jeton", 1, "c", time.Now(), time.Now().Add(time.Hour))
	})
	if err != nil {
		t.Fatal(err)
	}
	return db, func(k string) string { return map[string]string{"GATEWARDEN_DATA_DIR": dir}[k] }
}

// works dit si password ouvre le compte.
func works(t *testing.T, db *store.Store, password string) bool {
	t.Helper()
	_, hash, err := db.Credentials(t.Context(), "a@b.fr")
	if err != nil {
		t.Fatal(err)
	}
	return auth.VerifyPassword(hash, password)
}

// TestResetPassword : le mot de passe lu remplace l'ancien, les sessions
// tombent et le journal le dit, serveur en marche.
func TestResetPassword(t *testing.T) {
	db, env := account(t)
	var out strings.Builder
	if err := runReset([]string{"A@B.fr"}, strings.NewReader("un nouveau secret\n"), &out, env); err != nil {
		t.Fatal(err)
	}
	if !works(t, db, "un nouveau secret") || strings.Contains(out.String(), "un nouveau secret") {
		t.Fatal(out.String())
	}
	if _, err := db.Session(t.Context(), "jeton", time.Now()); err != store.ErrNotFound {
		t.Fatal("session toujours ouverte")
	}
	entries, _ := db.ListAudit(t.Context(), 1)
	if len(entries) != 1 || entries[0].Action != "user.reset" || entries[0].Object != "a@b.fr" {
		t.Fatal(entries)
	}
}

// TestResetGeneratesPassword : sans saisie, un mot de passe est tiré et affiché.
func TestResetGeneratesPassword(t *testing.T) {
	db, env := account(t)
	var out strings.Builder
	if err := runReset([]string{"a@b.fr"}, strings.NewReader(""), &out, env); err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(out.String())
	if !works(t, db, fields[len(fields)-1]) {
		t.Fatal(out.String())
	}
}

// TestResetRefused : compte inconnu, mot de passe court, base absente, arguments.
func TestResetRefused(t *testing.T) {
	db, env := account(t)
	empty := t.TempDir()
	for name, try := range map[string]struct {
		args  []string
		input string
		env   func(string) string
	}{
		"compte inconnu": {[]string{"x@b.fr"}, "un nouveau secret\n", env},
		"trop court":     {[]string{"a@b.fr"}, "court\n", env},
		"sans base":      {[]string{"a@b.fr"}, "", func(string) string { return empty }},
		"sans adresse":   {nil, "", env},
	} {
		var out strings.Builder
		if err := runReset(try.args, strings.NewReader(try.input), &out, try.env); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
	if !works(t, db, "ancien mot de passe") {
		t.Fatal("mot de passe modifié")
	}
	if matches, _ := filepath.Glob(filepath.Join(empty, "*")); matches != nil {
		t.Fatal("base créée", matches)
	}
}

// deleting supprime le compte pendant que la commande attend la saisie.
type deleting struct{ do func() }

// Read supprime puis signale la fin de la saisie.
func (d deleting) Read([]byte) (int, error) {
	d.do()
	return 0, io.EOF
}

// TestResetAccountGone : un compte supprimé entre-temps n'est pas « remplacé ».
func TestResetAccountGone(t *testing.T) {
	db, env := account(t)
	var out strings.Builder
	in := deleting{func() {
		if err := db.Tx(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.Exec("DELETE FROM users")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}}
	err := runReset([]string{"a@b.fr"}, in, &out, env)
	if err == nil || strings.Contains(out.String(), "remplacé") {
		t.Fatal(err, out.String())
	}
}
