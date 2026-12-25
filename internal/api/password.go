package api

import (
	"database/sql"
	"errors"
	"net/http"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

// changePassword remplace le mot de passe de l'utilisateur connecté, qui doit
// redonner l'actuel. Ses autres sessions sont fermées.
func (rt *router) changePassword(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in struct{ Current, New, Code string }
	if !readJSON(w, r, &in) {
		return
	}
	if !auth.ValidPassword(in.New) {
		fail(w, http.StatusUnprocessableEntity, "weak_password")
		return
	}
	id, hash, ok := rt.confirm(w, r, s, in.Current, in.Code)
	if !ok {
		return
	}
	cookie, _ := r.Cookie(cookieName) // présent : requireUser l'a lu
	newHash := auth.HashPassword(in.New)
	err := rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		if err := store.PasswordUnchanged(tx, id, hash); err != nil {
			return err
		}
		if err := store.SetPassword(tx, id, newHash, auth.HashToken(cookie.Value)); err != nil {
			return err
		}
		return store.AddAudit(tx, rt.config.Now(), s.Email, "user.password", s.Email, "")
	})
	if errors.Is(err, store.ErrPasswordChanged) {
		fail(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
