package api

import (
	"cmp"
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
	rt.mux.HandleFunc("POST /api/logout", rt.requireSession(rt.logout))
	rt.mux.HandleFunc("POST /api/me/password", rt.requireUser(rt.changePassword))
	rt.mux.HandleFunc("GET /api/me", rt.requireSession(func(w http.ResponseWriter, _ *http.Request, s store.Session) {
		writeSession(w, s)
	}))
}

// sessionView décrit la session ouverte et la version servie. Un visiteur non connecté ne la
// voit pas : elle dirait quelles failles essayer.
type sessionView struct {
	Email         string `json:"email"`
	CSRF          string `json:"csrf"`
	Version       string `json:"version"`
	Source        string `json:"source"`
	SecondFactor  bool   `json:"secondFactor"`  // le compte a la double authentification
	Required      bool   `json:"required"`      // elle est exigée de tous
	RecoveryCodes int    `json:"recoveryCodes"` // codes de secours restants
}

// writeSession répond la description de s.
func writeSession(w http.ResponseWriter, s store.Session) {
	writeJSON(w, http.StatusOK, sessionView{s.Email, s.CSRF, version.Version, version.Source, s.SecondFactor, s.Required, s.RecoveryCodes})
}

// requireUser est requireSession, et refuse aussi un compte qui doit d'abord activer la
// double authentification.
func (rt *router) requireUser(next userHandler) http.HandlerFunc {
	return rt.requireSession(func(w http.ResponseWriter, r *http.Request, s store.Session) {
		if s.MustEnroll() {
			fail(w, http.StatusForbidden, "second_factor_required")
			return
		}
		next(w, r, s)
	})
}

// requireSession vérifie la session et, hors GET et HEAD, le jeton CSRF. Sauf pour se
// déconnecter ou activer la double authentification, employer requireUser.
func (rt *router) requireSession(next userHandler) http.HandlerFunc {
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

// errNeedCode : le mot de passe est bon, mais le compte a la double authentification.
var errNeedCode = errors.New("code à demander")

// login vérifie le mot de passe, puis ouvre une session ; si le compte a la double
// authentification, il donne à la place un ticket pour POST /api/login/code.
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
	t := ticket{id, email, hash}
	err = rt.openSession(w, r, t, func(tx *sql.Tx) error {
		_, err := store.SecondFactorIn(tx, id)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return cmp.Or(err, errNeedCode)
	})
	switch {
	case err == nil:
	case errors.Is(err, errNeedCode):
		token := auth.NewToken()
		rt.tickets.put(auth.HashToken(token), t)
		writeJSON(w, http.StatusOK, map[string]string{"next": "code", "ticket": token})
	case errors.Is(err, store.ErrPasswordChanged):
		fail(w, http.StatusUnauthorized, "invalid_credentials")
	default:
		internalError(w, err)
	}
}

// openSession ouvre une session à t et y répond, si son mot de passe n'a pas changé et si
// check, appelé dans la même transaction, l'accepte. Sinon rien n'est ouvert et la réponse
// reste à écrire.
func (rt *router) openSession(w http.ResponseWriter, r *http.Request, t ticket, check func(*sql.Tx) error) error {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	token, csrf, now := auth.NewToken(), auth.NewToken(), rt.config.Now()
	err := rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		if err := store.PasswordUnchanged(tx, t.userID, t.hash); err != nil {
			return err
		}
		if err := check(tx); err != nil {
			return err
		}
		if err := store.CreateSession(tx, auth.HashToken(token), t.userID, csrf, now, now.Add(sessionTime)); err != nil {
			return err
		}
		return store.AddAudit(tx, now, t.email, "user.login", t.email, ip)
	})
	if err != nil {
		return err
	}
	s, err := rt.service.store.Session(r.Context(), auth.HashToken(token), now)
	if err != nil {
		return err
	}
	// Pas de Secure : l'interface est servie en HTTP sur le réseau local.
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTime.Seconds())})
	writeSession(w, s)
	return nil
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
