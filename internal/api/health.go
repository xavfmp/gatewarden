// Package api expose l'interface HTTP de Gatewarden : API JSON et interface web.
package api

import (
	"encoding/json"
	"net/http"
)

// Health répond à la sonde de santé, sans authentification.
func Health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// instanceHeader porte, sur la sonde de santé, l'identifiant de ce processus (voir
// router.reachesAdmin).
const instanceHeader = "X-Gatewarden-Instance"

// writeJSON écrit v en JSON avec le statut donné.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
