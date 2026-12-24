package api

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/caddycfg"
	"gatewarden/internal/store"
	"gatewarden/internal/version"
)

const (
	cookieName  = caddycfg.SessionCookie
	sessionTime = 12 * time.Hour
)

// dummyHash sert à passer autant de temps sur un compte inconnu que sur un vrai.
var dummyHash = auth.HashPassword("compte inexistant")

// userHandler est un handler réservé à un utilisateur connecté.
type userHandler func(w http.ResponseWriter, r *http.Request, s store.Session)

// authRoutes déclare l'initialisation et les sessions.
func (rt *router) authRoutes() {
	rt.mux.HandleFunc("GET /api/setup", rt.setupNeeded)
	rt.mux.HandleFunc("POST /api/setup", rt.setup)
	rt.mux.HandleFunc("POST /api/login", rt.login)
	rt.mux.HandleFunc("POST /api/logout", rt.requireUser(rt.logout))
	rt.mux.HandleFunc("POST /api/me/password", rt.requireUser(rt.changePassword))
	rt.mux.HandleFunc("GET /api/me", rt.requireUser(func(w http.ResponseWriter, _ *http.Request, s store.Session) {
		writeSession(w, s.Email, s.CSRF)
	}))
}

// writeSession décrit la session ouverte et la version servie. Un visiteur non
// connecté ne la voit pas : elle dirait quelles failles essayer.
func writeSession(w http.ResponseWriter, email, csrf string) {
	writeJSON(w, http.StatusOK, map[string]string{"email": email, "csrf": csrf,
		"version": version.Version, "source": version.Source})
}

// requireUser vérifie la session et, hors GET et HEAD, le jeton CSRF.
func (rt *router) requireUser(next userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(cookieName)
		if err != nil {
			fail(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		s, err := rt.service.store.Session(r.Context(), auth.HashToken(cookie.Value), rt.config.Now())
		if errors.Is(err, store.ErrNotFound) {
			fail(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err != nil {
			internalError(w, err)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.CSRF)) != 1 {
			fail(w, http.StatusForbidden, "csrf")
			return
		}
		next(w, r, s)
	}
}

// setupNeeded dit à l'interface s'il faut créer le premier compte.
func (rt *router) setupNeeded(w http.ResponseWriter, r *http.Request) {
	has, err := rt.service.store.HasUsers(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"needed": !has})
}

// setupOpen dit si cette installation est encore à initialiser et si la demande
// vient du réseau local. X-Forwarded-For est ignoré, il est falsifiable. En cas de
// refus, la réponse est écrite.
func (rt *router) setupOpen(w http.ResponseWriter, r *http.Request) bool {
	if has, err := rt.service.store.HasUsers(r.Context()); err != nil {
		internalError(w, err)
		return false
	} else if has {
		fail(w, http.StatusConflict, "setup_done")
		return false
	}
	if !auth.IsLocal(r.RemoteAddr) {
		fail(w, http.StatusForbidden, "not_local")
		return false
	}
	return true
}

// setupToken dit si token est le jeton des journaux. En cas de refus, la réponse
// est écrite.
func (rt *router) setupToken(w http.ResponseWriter, token string) bool {
	if rt.config.SetupToken == "" || subtle.ConstantTimeCompare([]byte(token), []byte(rt.config.SetupToken)) != 1 {
		fail(w, http.StatusForbidden, "bad_token")
		return false
	}
	return true
}

// setup crée le premier compte, si setupOpen et setupToken le permettent.
func (rt *router) setup(w http.ResponseWriter, r *http.Request) {
	var in struct{ Token, Email, Password string }
	if !readJSON(w, r, &in) {
		return
	}
	if !rt.setupOpen(w, r) || !rt.setupToken(w, in.Token) {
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
	hash := auth.HashPassword(in.Password)
	err := rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		if err := store.CreateFirstUser(tx, email, hash); err != nil {
			return err
		}
		return store.AddAudit(tx, rt.config.Now(), email, "user.setup", email, "")
	})
	if errors.Is(err, store.ErrSetupDone) {
		fail(w, http.StatusConflict, "setup_done")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]bool{"ok": true})
}

// login ouvre une session.
func (rt *router) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Email, Password string }
	if !readJSON(w, r, &in) {
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !rt.throttle.Allow(ip) {
		fail(w, http.StatusTooManyRequests, "throttled")
		return
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	id, hash, err := rt.service.store.Credentials(context.WithoutCancel(r.Context()), email)
	if errors.Is(err, store.ErrNotFound) {
		hash = dummyHash
	} else if err != nil {
		internalError(w, err)
		return
	}
	if len(in.Password) > auth.MaxPassword || !auth.VerifyPassword(hash, in.Password) || id == 0 {
		fail(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	rt.throttle.Reset(ip)
	token, csrf, now := auth.NewToken(), auth.NewToken(), rt.config.Now()
	err = rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		if err := store.PasswordUnchanged(tx, id, hash); err != nil {
			return err
		}
		if err := store.CreateSession(tx, auth.HashToken(token), id, csrf, now, now.Add(sessionTime)); err != nil {
			return err
		}
		return store.AddAudit(tx, now, email, "user.login", email, ip)
	})
	if errors.Is(err, store.ErrPasswordChanged) {
		fail(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	// Pas de Secure : l'interface est servie en HTTP sur le réseau local.
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTime.Seconds())})
	writeSession(w, email, csrf)
}

// logout ferme la session courante.
func (rt *router) logout(w http.ResponseWriter, r *http.Request, _ store.Session) {
	cookie, _ := r.Cookie(cookieName) // présent : requireUser l'a lu
	if err := rt.service.store.DeleteSession(r.Context(), auth.HashToken(cookie.Value)); err != nil {
		internalError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
