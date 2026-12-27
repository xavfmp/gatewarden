package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"

	"gatewarden/internal/geoip"
	"gatewarden/internal/store"
)

// CountryUpdates met à jour la base des pays (voir geoip.Updater).
type CountryUpdates interface {
	State() geoip.State
	SetEnabled(enabled bool) error
}

// countryRoutes déclare les pays et leur mise à jour, absente si rien ne la fait.
func (rt *router) countryRoutes() {
	rt.mux.HandleFunc("GET /api/countries", rt.requireUser(rt.countries))
	if rt.config.Countries != nil {
		rt.mux.HandleFunc("GET /api/countries/update", rt.requireUser(rt.countryUpdate))
		rt.mux.HandleFunc("PUT /api/countries/update", rt.requireUser(rt.saveCountryUpdate))
	}
}

// countries renvoie les codes des pays que l'on peut chercher.
func (rt *router) countries(w http.ResponseWriter, _ *http.Request, _ store.Session) {
	writeJSON(w, http.StatusOK, geoip.Codes())
}

// countryUpdate renvoie l'état de la mise à jour.
func (rt *router) countryUpdate(w http.ResponseWriter, _ *http.Request, _ store.Session) {
	writeJSON(w, http.StatusOK, rt.config.Countries.State())
}

// saveCountryUpdate active ou désactive la mise à jour, et l'inscrit au journal : elle
// fait appeler un service extérieur.
func (rt *router) saveCountryUpdate(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in struct{ Enabled bool }
	if !readJSON(w, r, &in) {
		return
	}
	// Le réglage est un fichier : écrit en dernier, son échec annule l'entrée du journal.
	// Un navigateur qui part entre les deux ne doit rien annuler.
	err := rt.service.store.Tx(context.WithoutCancel(r.Context()), func(tx *sql.Tx) error {
		if err := store.AddAudit(tx, rt.config.Now(), s.Email, "logs.countries", "", fmt.Sprintf("enabled: %t", in.Enabled)); err != nil {
			return err
		}
		return rt.config.Countries.SetEnabled(in.Enabled)
	})
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rt.config.Countries.State())
}
