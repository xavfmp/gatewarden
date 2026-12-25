package main

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/store"
)

// TestDisable2FACommand : la double authentification est retirée serveur en marche, les
// sessions tombent, le mot de passe reste, et le journal le dit.
func TestDisable2FACommand(t *testing.T) {
	db, env := account(t)
	var out strings.Builder
	if err := runDisable2FA([]string{"a@b.fr"}, &out, env); err == nil || !strings.Contains(err.Error(), "n'a pas") {
		t.Fatal(err)
	}
	err := db.Tx(t.Context(), func(tx *sql.Tx) error {
		return store.EnableSecondFactor(tx, 1, store.SecondFactor{Secret: "SECRET"}, []string{"h"}, "jeton")
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runDisable2FA([]string{" A@B.fr"}, &out, env); err != nil {
		t.Fatal(err)
	}
	if users, err := db.ListUsers(t.Context()); err != nil || users[0].SecondFactor {
		t.Fatal(users, err)
	}
	if _, err := db.Session(t.Context(), "jeton", time.Now()); err != store.ErrNotFound {
		t.Fatal("session toujours ouverte")
	}
	if !works(t, db, "ancien mot de passe") || strings.Contains(out.String(), "SECRET") {
		t.Fatal(out.String())
	}
	entries, _ := db.ListAudit(t.Context(), 1)
	if len(entries) != 1 || entries[0].Action != "user.2fa.disable" || entries[0].Object != "a@b.fr" {
		t.Fatal(entries)
	}
	for _, args := range [][]string{nil, {"x@b.fr"}, {"a@b.fr", "c"}} {
		if err := runDisable2FA(args, &out, env); err == nil {
			t.Error(args, "accepté")
		}
	}
}
