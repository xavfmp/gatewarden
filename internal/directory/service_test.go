package directory

import (
	"context"
	"database/sql"
	"net"
	"path/filepath"
	"testing"
	"time"

	"gatewarden/internal/store"
)

// TestAbandonedLogin : un visiteur qui s'en va ne fait pas passer l'annuaire pour
// en panne.
func TestAbandonedLogin(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0") // accepte, sans jamais répondre
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	db, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	err = db.Tx(t.Context(), func(tx *sql.Tx) error {
		return store.SaveDirectory(tx, &store.Directory{Enabled: true, URL: "ldap://" + silent.Addr().String(), BindDN: "cn=x", Password: "x",
			Base: "dc=x", Filter: "(uid=%s)", AttrID: "id", AttrName: "uid", Version: 1})
	})
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	if _, err := s.Login(ctx, "alice", "x"); err == nil {
		t.Fatal("connexion acceptée")
	}
	if got := s.Status(); got.Code != "" {
		t.Fatal("fausse panne", got)
	}
}
