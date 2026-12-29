package api

import (
	"database/sql"
	"errors"
	"net/http"

	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// Adresses jamais bannies : CrowdSec ne les refuse sur aucun site, et ne voit pas leurs
// requêtes. Gatewarden les applique lui-même dans Caddy ; CrowdSec n'en sait rien.

// allowedRoutes déclare leur liste.
func (rt *router) allowedRoutes() {
	rt.mux.HandleFunc("GET /api/security/allowed", rt.requireUser(rt.listAllowed))
	rt.mux.HandleFunc("POST /api/security/allowed", rt.requireUser(rt.addAllowed))
	rt.mux.HandleFunc("DELETE /api/security/allowed/{id}", rt.requireUser(rt.deleteAllowed))
}

// listAllowed renvoie ces adresses.
func (rt *router) listAllowed(w http.ResponseWriter, r *http.Request, _ store.Session) {
	list, err := rt.service.store.Allowed(r.Context())
	reply(w, http.StatusOK, list, err)
}

// addAllowed ajoute une adresse ou une plage. Bannie, elle passe aussitôt.
func (rt *router) addAllowed(w http.ResponseWriter, r *http.Request, s store.Session) {
	var a host.AllowedAddress
	if !readJSON(w, r, &a) {
		return
	}
	a.Normalize()
	if errs := a.Validate(); len(errs) > 0 {
		hostError(w, errInvalid(errs))
		return
	}
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "allowed.add", func(tx *sql.Tx) (auditInfo, error) {
		return auditInfo{Object: a.Address, Detail: a.Note}, store.AddAllowed(tx, &a)
	})
	switch {
	case errors.Is(err, store.ErrAddressTaken):
		fail(w, http.StatusConflict, "address_taken")
	case errors.Is(err, store.ErrTooManyAllowed):
		fail(w, http.StatusConflict, "too_many_addresses")
	default:
		reply(w, http.StatusCreated, a, err)
	}
}

// deleteAllowed retire une adresse : CrowdSec la contrôle de nouveau.
func (rt *router) deleteAllowed(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "allowed.delete", func(tx *sql.Tx) (auditInfo, error) {
		a, err := store.DeleteAllowed(tx, id)
		return auditInfo{Object: a.Address, Detail: a.Note}, err
	})
	reply(w, http.StatusOK, done, err)
}
