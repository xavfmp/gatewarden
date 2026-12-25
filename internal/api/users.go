package api

import (
	"database/sql"
	"errors"
	"net/http"
	"net/mail"
	"strings"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

// userRoutes déclare la gestion des comptes d'administration.
func (rt *router) userRoutes() {
	rt.mux.HandleFunc("GET /api/users", rt.requireUser(rt.listUsers))
	rt.mux.HandleFunc("POST /api/users", rt.requireUser(rt.createUser))
	rt.mux.HandleFunc("DELETE /api/users/{id}", rt.requireUser(rt.deleteUser))
}

// parseEmail met une adresse sous sa forme canonique et dit si elle en est une.
func parseEmail(input string) (string, bool) {
	email := strings.ToLower(strings.TrimSpace(input))
	a, err := mail.ParseAddress(email)
	return email, err == nil && a.Address == email
}

// listUsers renvoie les comptes, sans leurs empreintes.
func (rt *router) listUsers(w http.ResponseWriter, r *http.Request, _ store.Session) {
	users, err := rt.service.store.ListUsers(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, users)
}

// createUser ajoute un administrateur. Le mot de passe du demandeur (current) est redemandé :
// une session volée se donnerait sinon un compte à elle, sans double authentification.
func (rt *router) createUser(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in struct{ Email, Password, Current, Code string }
	if !readJSON(w, r, &in) {
		return
	}
	email, ok := parseEmail(in.Email)
	if !ok {
		fail(w, http.StatusUnprocessableEntity, "invalid_email")
		return
	}
	if !auth.ValidPassword(in.Password) {
		fail(w, http.StatusUnprocessableEntity, "weak_password")
		return
	}
	if _, _, ok := rt.confirm(w, r, s, in.Current, in.Code); !ok {
		return
	}
	hash := auth.HashPassword(in.Password)
	var user store.User
	err := rt.service.store.Tx(r.Context(), func(tx *sql.Tx) (err error) {
		if user, err = store.CreateUser(tx, email, hash); err != nil {
			return err
		}
		return store.AddAudit(tx, rt.config.Now(), s.Email, "user.create", email, "")
	})
	if errors.Is(err, store.ErrEmailTaken) {
		fail(w, http.StatusConflict, "email_taken")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, user)
}

// deleteUser retire un administrateur ; ses sessions tombent avec lui. Le mot de passe du
// demandeur est redemandé, comme pour en ajouter un.
func (rt *router) deleteUser(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct{ Password, Code string }
	if !readJSON(w, r, &in) {
		return
	}
	if id == s.UserID {
		fail(w, http.StatusConflict, "self_delete") // avant de consommer un code
		return
	}
	if _, _, ok := rt.confirm(w, r, s, in.Password, in.Code); !ok {
		return
	}
	err := rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		email, err := store.DeleteUser(tx, id, s.Email)
		if err != nil {
			return err
		}
		return store.AddAudit(tx, rt.config.Now(), s.Email, "user.delete", email, "")
	})
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found")
	case errors.Is(err, store.ErrSelfDelete):
		fail(w, http.StatusConflict, "self_delete")
	case errors.Is(err, store.ErrLastAdmin):
		fail(w, http.StatusConflict, "last_admin")
	case errors.Is(err, store.ErrRequesterGone):
		fail(w, http.StatusUnauthorized, "unauthorized")
	default:
		internalError(w, err)
	}
}
