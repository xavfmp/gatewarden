package api

import (
	"database/sql"
	"errors"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

const (
	// ticketTime est le temps laissé pour saisir le code après le mot de passe.
	ticketTime = 5 * time.Minute
	// enrollTime est le temps laissé pour installer une application et y scanner le QR code.
	enrollTime = 15 * time.Minute
)

// Erreurs d'un code saisi.
var (
	errBadCode  = errors.New("code faux")
	errUsedCode = errors.New("code déjà employé")
)

// pending garde en mémoire, un temps limité, ce qui attend une seconde étape. Un
// redémarrage l'oublie : il suffit de recommencer.
type pending[T any] struct {
	now   func() time.Time
	life  time.Duration
	mu    sync.Mutex
	items map[string]pendingItem[T]
}

// pendingItem est une valeur en attente jusqu'à expires.
type pendingItem[T any] struct {
	value   T
	expires time.Time
}

// newPending crée une attente de durée life.
func newPending[T any](now func() time.Time, life time.Duration) *pending[T] {
	return &pending[T]{now: now, life: life, items: map[string]pendingItem[T]{}}
}

// put range value sous key, et oublie ce qui a expiré.
func (p *pending[T]) put(key string, value T) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for k, item := range p.items {
		if !now.Before(item.expires) {
			delete(p.items, k)
		}
	}
	p.items[key] = pendingItem[T]{value, now.Add(p.life)}
}

// get renvoie la valeur rangée sous key, si elle vaut encore.
func (p *pending[T]) get(key string) (value T, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	item, ok := p.items[key]
	if !ok || !p.now().Before(item.expires) {
		return value, false
	}
	return item.value, true
}

// take retire la valeur rangée sous key, et dit si elle y était encore : de deux demandes
// simultanées, une seule l'obtient.
func (p *pending[T]) take(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	item, ok := p.items[key]
	delete(p.items, key)
	return ok && p.now().Before(item.expires)
}

// ticket est une connexion dont le mot de passe est bon, en attente du code.
type ticket struct {
	userID int64
	email  string
	hash   string // empreinte vérifiée : si le mot de passe change entre-temps, tout est à refaire
}

// secondFactorRoutes déclare la double authentification. Les deux premières routes restent
// ouvertes à qui doit encore l'activer.
func (rt *router) secondFactorRoutes() {
	rt.mux.HandleFunc("POST /api/login/code", rt.loginCode)
	rt.mux.HandleFunc("POST /api/me/second-factor", rt.requireSession(rt.startSecondFactor))
	rt.mux.HandleFunc("POST /api/me/second-factor/enable", rt.requireSession(rt.enableSecondFactor))
	rt.mux.HandleFunc("POST /api/me/second-factor/codes", rt.requireUser(rt.renewRecoveryCodes))
	rt.mux.HandleFunc("POST /api/me/second-factor/disable", rt.requireUser(rt.disableOwnSecondFactor))
	rt.mux.HandleFunc("POST /api/users/{id}/second-factor/disable", rt.requireUser(rt.disableSecondFactor))
	rt.mux.HandleFunc("PUT /api/second-factor/required", rt.requireUser(rt.requireSecondFactor))
}

// spend vérifie et consomme, dans tx, un code à six chiffres ou un code de secours de
// userID. Renvoie store.ErrNotFound si le compte n'a pas la double authentification,
// errBadCode ou errUsedCode si le code ne passe pas. left est le nombre de codes de secours
// restants si c'en était un, -1 sinon.
func (rt *router) spend(tx *sql.Tx, userID int64, email, code string) (left int, err error) {
	factor, err := store.SecondFactorIn(tx, userID)
	if err != nil {
		return -1, err
	}
	now := rt.config.Now()
	if hash := auth.HashRecoveryCode(code); hash != "" {
		left, err := store.UseRecoveryCode(tx, userID, hash)
		if errors.Is(err, store.ErrCodeInvalid) {
			return -1, errBadCode
		}
		if err != nil {
			return -1, err
		}
		return left, store.AddAudit(tx, now, email, "user.2fa.recovery", email, "left: "+strconv.Itoa(left))
	}
	step, ok := auth.CheckCode(factor.Secret, code, now, factor.LastStep)
	switch {
	case ok:
		return -1, store.UseStep(tx, userID, step)
	case step != 0:
		return -1, errUsedCode
	}
	return -1, errBadCode
}

// Essais de code : comptés par compte et non par adresse, car derrière Docker tous les
// visiteurs peuvent avoir la même. Ceux de la connexion et ceux d'une session ouverte ont
// chacun leur compte : qui n'a que le mot de passe ne doit pas empêcher le propriétaire,
// encore connecté, d'en changer.

// loginAttempts est la clé des essais de connexion de t. Elle suit le mot de passe : en
// changer rend aussitôt la main au propriétaire.
func loginAttempts(t ticket) string { return "login:" + strconv.FormatInt(t.userID, 10) + ":" + t.hash }

// sessionAttempts est la clé des essais du compte userID dans une session ouverte.
func sessionAttempts(userID int64) string { return "session:" + strconv.FormatInt(userID, 10) }

// codeAllowed compte un essai sous key. En cas de refus, la réponse est écrite.
func (rt *router) codeAllowed(w http.ResponseWriter, key string) bool {
	if rt.codes.Allow(key) {
		return true
	}
	fail(w, http.StatusTooManyRequests, "code_throttled")
	return false
}

// badCode refuse un code, avec l'heure du serveur : une horloge fausse les refuse tous, et
// rien d'autre ne le montrerait.
func (rt *router) badCode(w http.ResponseWriter, code string) {
	writeJSON(w, http.StatusUnauthorized, map[string]any{"error": code, "now": rt.config.Now().Unix()})
}

// codeFailure répond à une erreur de spend.
func (rt *router) codeFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errUsedCode):
		rt.badCode(w, "used_code")
	case errors.Is(err, errBadCode):
		rt.badCode(w, "bad_code")
	default:
		internalError(w, err)
	}
}

// confirm redemande le mot de passe du compte connecté, et son code s'il a la double
// authentification : une session volée ne suffit pas aux actions sensibles. Les essais sont
// limités comme à la connexion. En cas de refus, la réponse est écrite. id et hash sont à
// revérifier avec store.PasswordUnchanged avant de modifier le compte.
//
// Le code est consommé : à appeler après toutes les vérifications qui peuvent l'être avant,
// pour ne pas faire attendre le suivant à cause d'une faute de saisie.
func (rt *router) confirm(w http.ResponseWriter, r *http.Request, s store.Session, password, code string) (id int64, hash string, ok bool) {
	if id, hash, ok = rt.checkPassword(w, r, s, password); !ok {
		return 0, "", false
	}
	guarded := false
	err := rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		_, err := store.SecondFactorIn(tx, id)
		guarded = err == nil
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	})
	if err != nil {
		internalError(w, err)
		return 0, "", false
	}
	if !guarded {
		return id, hash, true
	}
	if code == "" {
		fail(w, http.StatusUnauthorized, "code_required") // pas un essai
		return 0, "", false
	}
	if !rt.codeAllowed(w, sessionAttempts(id)) {
		return 0, "", false
	}
	left := -1
	err = rt.service.store.Tx(r.Context(), func(tx *sql.Tx) (err error) {
		left, err = rt.spend(tx, id, s.Email, code)
		return err
	})
	if err != nil {
		rt.codeFailure(w, err)
		return 0, "", false
	}
	if left >= 0 {
		w.Header().Set("X-Recovery-Codes", strconv.Itoa(left)) // vrai même si l'action échoue ensuite
	}
	rt.codes.Reset(sessionAttempts(id))
	return id, hash, true
}

// loginCode échange le ticket de la première étape et un code contre une session.
func (rt *router) loginCode(w http.ResponseWriter, r *http.Request) {
	var in struct{ Ticket, Code string }
	if !readJSON(w, r, &in) {
		return
	}
	key := auth.HashToken(in.Ticket)
	t, ok := rt.tickets.get(key)
	if !ok {
		fail(w, http.StatusUnauthorized, "login_expired")
		return
	}
	if in.Code == "" {
		fail(w, http.StatusUnauthorized, "code_required") // Entrée trop tôt : pas un essai
		return
	}
	if !rt.codeAllowed(w, loginAttempts(t)) {
		return
	}
	err := rt.openSession(w, r, t, func(tx *sql.Tx) error {
		if _, err := rt.spend(tx, t.userID, t.email, in.Code); err != nil {
			return err
		}
		if !rt.tickets.take(key) {
			return store.ErrPasswordChanged // l'autre de deux demandes simultanées l'a eu
		}
		return nil
	})
	switch {
	case err == nil:
		rt.codes.Reset(loginAttempts(t))
	case errors.Is(err, store.ErrPasswordChanged), errors.Is(err, store.ErrNotFound):
		// Mot de passe changé, compte supprimé ou double authentification retirée entre les
		// deux étapes : la première est à refaire.
		rt.tickets.take(key)
		fail(w, http.StatusUnauthorized, "login_expired")
	default:
		if rt.codes.Exhausted(loginAttempts(t)) {
			rt.reportGuesses(r, t.email)
		}
		rt.codeFailure(w, err)
	}
}

// reportGuesses inscrit au journal que les codes de email sont bloqués : quelqu'un a son mot
// de passe, et le propriétaire doit pouvoir le voir.
func (rt *router) reportGuesses(r *http.Request, email string) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	err := rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		return store.AddAudit(tx, rt.config.Now(), email, "user.2fa.blocked", email, ip)
	})
	if err != nil {
		log.Printf("journal : %v", err)
	}
}

// startSecondFactor tire une clé, après vérification du mot de passe. Rien n'est actif
// avant enableSecondFactor : fermer l'onglet ne change rien.
func (rt *router) startSecondFactor(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in struct{ Password string }
	if !readJSON(w, r, &in) {
		return
	}
	if s.SecondFactor {
		fail(w, http.StatusConflict, "second_factor_on")
		return
	}
	if _, _, ok := rt.checkPassword(w, r, s, in.Password); !ok {
		return
	}
	secret := auth.NewSecret()
	rt.enrolling.put(sessionKey(r), secret)
	writeJSON(w, http.StatusOK, map[string]any{"secret": secret, "uri": auth.KeyURI(secret, s.Email)})
}

// enableSecondFactor l'active contre un code valable, preuve que l'application est bien
// réglée, et rend les codes de secours : c'est la seule fois qu'ils sont montrés.
func (rt *router) enableSecondFactor(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in struct{ Code string }
	if !readJSON(w, r, &in) {
		return
	}
	key := sessionKey(r)
	secret, ok := rt.enrolling.get(key)
	if !ok {
		fail(w, http.StatusConflict, "enroll_expired")
		return
	}
	now := rt.config.Now()
	step, ok := auth.CheckCode(secret, in.Code, now, 0)
	if !ok {
		rt.badCode(w, "bad_code")
		return
	}
	shown, hashes := auth.NewRecoveryCodes()
	err := rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		if err := store.EnableSecondFactor(tx, s.UserID, store.SecondFactor{Secret: secret, LastStep: step}, hashes, key); err != nil {
			return err
		}
		return store.AddAudit(tx, now, s.Email, "user.2fa.enable", s.Email, "")
	})
	if errors.Is(err, store.ErrFactorExists) {
		fail(w, http.StatusConflict, "second_factor_on")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	rt.enrolling.take(key)
	writeJSON(w, http.StatusOK, map[string][]string{"codes": shown})
}

// renewRecoveryCodes remplace les codes de secours ; les anciens ne valent plus rien.
func (rt *router) renewRecoveryCodes(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in struct{ Password, Code string }
	if !readJSON(w, r, &in) {
		return
	}
	if !s.SecondFactor {
		fail(w, http.StatusConflict, "second_factor_missing")
		return
	}
	if _, _, ok := rt.confirm(w, r, s, in.Password, in.Code); !ok {
		return
	}
	shown, hashes := auth.NewRecoveryCodes()
	err := rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		if _, err := store.SecondFactorIn(tx, s.UserID); err != nil {
			return err
		}
		if err := store.SetRecoveryCodes(tx, s.UserID, hashes); err != nil {
			return err
		}
		return store.AddAudit(tx, rt.config.Now(), s.Email, "user.2fa.codes", s.Email, "")
	})
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusConflict, "second_factor_missing") // retirée entre-temps
		return
	}
	reply(w, http.StatusOK, map[string][]string{"codes": shown}, err)
}

// disableOwnSecondFactor la retire au compte connecté. C'est aussi le premier pas d'un
// changement de téléphone.
func (rt *router) disableOwnSecondFactor(w http.ResponseWriter, r *http.Request, s store.Session) {
	rt.dropSecondFactor(w, r, s, s.UserID)
}

// disableSecondFactor la retire à un autre administrateur, qui a perdu son téléphone.
func (rt *router) disableSecondFactor(w http.ResponseWriter, r *http.Request, s store.Session) {
	if id, ok := pathID(w, r); ok {
		rt.dropSecondFactor(w, r, s, id)
	}
}

// dropSecondFactor la retire au compte target et ferme ses sessions, sauf celle qui le
// demande.
func (rt *router) dropSecondFactor(w http.ResponseWriter, r *http.Request, s store.Session, target int64) {
	var in struct{ Password, Code string }
	if !readJSON(w, r, &in) {
		return
	}
	if _, _, ok := rt.confirm(w, r, s, in.Password, in.Code); !ok {
		return
	}
	err := rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		email, err := store.UserEmail(tx, target)
		if err != nil {
			return err
		}
		if err := store.DisableSecondFactor(tx, target, sessionKey(r)); err != nil {
			return err
		}
		return store.AddAudit(tx, rt.config.Now(), s.Email, "user.2fa.disable", email, "")
	})
	reply(w, http.StatusOK, done, err)
}

// requireSecondFactor l'exige, ou non, de tous. Seul qui l'a déjà peut l'imposer.
func (rt *router) requireSecondFactor(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in struct {
		Required       bool
		Password, Code string
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Required && !s.SecondFactor {
		fail(w, http.StatusConflict, "second_factor_missing")
		return
	}
	if _, _, ok := rt.confirm(w, r, s, in.Password, in.Code); !ok {
		return
	}
	err := rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		if err := store.RequireSecondFactor(tx, in.Required); err != nil {
			return err
		}
		return store.AddAudit(tx, rt.config.Now(), s.Email, "user.2fa.required", "", strconv.FormatBool(in.Required))
	})
	if err == nil {
		log.Printf("double authentification exigée de tous : %t, par %s", in.Required, s.Email)
	}
	reply(w, http.StatusOK, done, err)
}

// sessionKey est l'empreinte du cookie de la demande, que requireSession a déjà lu.
func sessionKey(r *http.Request) string {
	cookie, _ := r.Cookie(cookieName)
	return auth.HashToken(cookie.Value)
}
