package api

import (
	"database/sql"
	"testing"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

// TestLoginDuringPasswordReset : une connexion vérifiée avec l'ancien mot de
// passe n'ouvre pas de session s'il a été remplacé entre-temps.
func TestLoginDuringPasswordReset(t *testing.T) {
	c, _, s, _ := signedIn(t)
	calls := 0
	c.h = NewRouter(s, RouterConfig{Now: func() time.Time {
		// 1er appel : limiteur, avant la vérification ; 2e : après elle.
		if calls++; calls == 2 {
			id, _, err := s.store.Credentials(t.Context(), "admin@exemple.fr")
			if err != nil {
				t.Fatal(err)
			}
			err = s.store.Tx(t.Context(), func(tx *sql.Tx) error {
				return store.SetPassword(tx, id, auth.HashPassword("nouveau mot de passe"), "")
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		return time.Unix(1_800_000_000, 0)
	}})
	c.cookie, c.csrf = nil, ""
	c.expect(t, "POST", "/api/login", loginBody, 401, "invalid_credentials")
	if calls < 2 || c.cookie != nil {
		t.Fatal(calls, c.cookie)
	}
}
