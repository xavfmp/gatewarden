package api

import (
	"database/sql"
	"errors"
	"net"
	"net/http"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

// changePassword remplace le mot de passe de l'utilisateur connecté, qui doit
// redonner l'actuel. Ses autres sessions sont fermées.
func (rt *router) changePassword(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in struct{ Current, New string }
	if !readJSON(w, r, &in) {
		return
	}
	if !auth.ValidPassword(in.New) {
		fail(w, http.StatusUnprocessableEntity, "weak_password")
		return
	}
	// Même limite qu'à la connexion : une session volée ne permet pas de deviner
	// le mot de passe.
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !rt.throttle.Allow(ip) {
		fail(w, http.StatusTooManyRequests, "throttled")
		return
	}
	id, hash, err := rt.service.store.Credentials(r.Context(), s.Email)
	if err != nil {
		internalError(w, err)
		return
	}
	if len(in.Current) > auth.MaxPassword || !auth.VerifyPassword(hash, in.Current) {
		fail(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	rt.throttle.Reset(ip)
	cookie, _ := r.Cookie(cookieName) // présent : requireUser l'a lu
	newHash := auth.HashPassword(in.New)
	err = rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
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
