package portal

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

// dummyHash sert à passer autant de temps sur un compte inconnu que sur un vrai.
var dummyHash = auth.HashPassword("membre inexistant")

// login connecte un membre par mot de passe. La réponse ne dit pas ce qui ne va
// pas : ni si le nom existe, ni si le compte est désactivé ou sans mot de passe.
func (p *Portal) login(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(w, r) {
		return
	}
	var in struct {
		Name, Password string
		Remember       bool
	}
	if !readJSON(w, r, &in) {
		return
	}
	name := truncate(strings.ToLower(strings.TrimSpace(in.Name)), 100)
	address := clientKey(r)
	// Compté avant la vérification : des essais simultanés ne contournent rien. La
	// limite par compte ne vaut que pour le mot de passe : quand un attaquant
	// l'épuise, le membre entre encore avec sa passkey.
	if !p.byAddress.Allow(address) || !p.byAccount.Allow(name) {
		fail(w, http.StatusTooManyRequests, "throttled")
		return
	}
	m, hash, err := p.store.MemberCredentials(r.Context(), name)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internalError(w, err)
		return
	}
	usable := err == nil && m.Enabled && hash != "" && len(in.Password) <= auth.MaxPassword
	if !usable {
		hash, in.Password = dummyHash, ""
	}
	ok, err := p.passwords.Verify(hash, in.Password)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "busy")
		return
	}
	if !ok || !usable {
		fail(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	err = p.openSession(w, r, m, false, in.Remember, func(tx *sql.Tx) error { return store.MemberUnchanged(tx, m.ID, hash) })
	if errors.Is(err, store.ErrPasswordChanged) {
		fail(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	p.byAddress.Reset(address)
	p.byAccount.Reset(name)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
