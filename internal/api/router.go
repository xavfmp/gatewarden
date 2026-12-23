package api

import (
	"encoding/json"
	"log"
	"mime"
	"net/http"
	"time"

	"gatewarden/internal/auth"
)

// RouterConfig règle le routeur.
type RouterConfig struct {
	SetupToken string           // exigé pour créer le premier compte
	Now        func() time.Time // horloge ; time.Now si nil
}

// router porte l'état partagé des handlers.
type router struct {
	service  *Service
	config   RouterConfig
	throttle *auth.Throttle
	mux      *http.ServeMux
}

// NewRouter renvoie les routes de l'API.
func NewRouter(s *Service, cfg RouterConfig) http.Handler {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	rt := &router{service: s, config: cfg, throttle: auth.NewThrottle(cfg.Now), mux: http.NewServeMux()}
	rt.mux.HandleFunc("GET /api/health", Health)
	rt.authRoutes()
	rt.hostRoutes()
	rt.mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { fail(w, http.StatusNotFound, "not_found") })
	return securityHeaders(rt.mux)
}

// securityHeaders interdit l'affichage dans un cadre et les ressources externes.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// fail répond {"error": code} ; code est une clé de traduction.
func fail(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

// internalError journalise err et répond sans détail.
func internalError(w http.ResponseWriter, err error) {
	log.Printf("erreur interne : %v", err)
	fail(w, http.StatusInternalServerError, "internal")
}

// readJSON décode le corps dans v. Exiger ce type de contenu empêche un
// formulaire d'un autre site de déclencher une action.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "application/json" {
		fail(w, http.StatusUnsupportedMediaType, "bad_request")
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return false
	}
	return true
}
