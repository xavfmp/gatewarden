package portal

import (
	"database/sql"
	"errors"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"gatewarden/internal/auth"
	"gatewarden/internal/directory"
	"gatewarden/internal/store"
)

// dummyHash sert à passer autant de temps sur un compte inconnu que sur un vrai.
var dummyHash = auth.HashPassword("membre inexistant")

// accountKey réunit les écritures d'un nom qu'un annuaire peut confondre : accents, lettres
// pleine chasse, espaces répétées, caractères invisibles. Chacune aurait sinon sa propre limite d'essais.
func accountKey(name string) string {
	bare := strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Mn, unicode.Cf) {
			return -1
		}
		return r
	}, norm.NFKD.String(name))
	return strings.Join(strings.Fields(strings.ToLower(bare)), " ")
}

// login connecte un membre par mot de passe. La réponse ne dit pas ce qui ne va
// pas : ni si le nom existe, ni si le compte est désactivé ou sans mot de passe.
// Un membre local l'emporte ; les autres noms sont cherchés dans l'annuaire, s'il
// y en a un.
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
	start := time.Now()
	name := truncate(strings.ToLower(strings.TrimSpace(in.Name)), 100)
	address := clientKey(r)
	// Compté avant la vérification : des essais simultanés ne contournent rien. La
	// limite par compte ne vaut que pour le mot de passe : quand un attaquant
	// l'épuise, le membre entre encore avec sa passkey.
	// Une adresse privée peut être celle de la passerelle Docker, commune à tous les
	// visiteurs : la limiter laisserait un inconnu les bloquer tous.
	if !auth.IsLocal(net.JoinHostPort(r.Header.Get("X-Forwarded-For"), "0")) && !p.byAddress.Allow(address) || !p.byAccount.Allow(accountKey(name)) {
		fail(w, http.StatusTooManyRequests, "throttled")
		return
	}
	external, err := p.directoryEnabled(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	m, hash, err := p.store.MemberCredentials(r.Context(), name)
	unknown := errors.Is(err, store.ErrNotFound)
	switch {
	case err != nil && !unknown:
		internalError(w, err)
		return
	case external && (unknown || m.Source == store.MemberLDAP):
		hash = ""
		m, err = p.directoryPassword(r, name, in.Password)
	default:
		err = p.localPassword(m, hash, in.Password)
	}
	if err == nil {
		// Relu dans la transaction : ni désactivé, ni changé depuis la vérification.
		err = p.openSession(w, r, m, false, in.Remember, func(tx *sql.Tx) error { return store.MemberUnchanged(tx, m.ID, hash) })
	}
	switch {
	case errors.Is(err, auth.ErrBusy):
		fail(w, http.StatusServiceUnavailable, "busy")
	case errors.Is(err, errRefused) || errors.Is(err, store.ErrPasswordChanged):
		p.refuse(w, r, start, external)
	case err != nil:
		internalError(w, err)
	default:
		p.byAddress.Reset(address)
		p.byAccount.Reset(accountKey(name))
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// errRefused : le nom et le mot de passe ne connectent personne.
var errRefused = errors.New("connexion refusée")

// localPassword vérifie le mot de passe d'un membre géré ici ; m vide : inconnu.
func (p *Portal) localPassword(m store.Member, hash, password string) error {
	usable := m.Enabled && hash != "" && len(password) <= auth.MaxPassword
	if !usable {
		hash, password = dummyHash, ""
	}
	ok, err := p.passwords.Verify(hash, password)
	if err == nil && !(ok && usable) {
		err = errRefused
	}
	return err
}

// directoryPassword vérifie le mot de passe d'une personne de l'annuaire, et
// l'inscrit parmi les membres à sa première connexion.
func (p *Portal) directoryPassword(r *http.Request, name, password string) (store.Member, error) {
	if len(password) > auth.MaxPassword {
		return store.Member{}, errRefused
	}
	person, err := p.directory.Login(r.Context(), name, password)
	if err == nil {
		person, err = p.saveDirectory(r.Context(), person)
	}
	switch {
	case errors.Is(err, directory.ErrDenied):
		return person, errRefused
	case errors.Is(err, directory.ErrAmbiguous), errors.Is(err, directory.ErrUnavailable), errors.Is(err, store.ErrNameTaken):
		log.Printf("portail : connexion par l'annuaire refusée : %v", err)
		return person, errRefused
	}
	return person, err
}

// refuse répond à une connexion refusée. Avec un annuaire, dont le temps de réponse
// varie, tous les refus attendent autant, et disent tous s'il est en panne : on
// n'apprend ni quels noms existent, ni où.
func (p *Portal) refuse(w http.ResponseWriter, r *http.Request, start time.Time, external bool) {
	code := "invalid_credentials"
	if external {
		if p.directory.Status().Code != "" {
			code = "directory_unavailable"
		}
		select {
		case <-time.After(time.Until(start.Add(p.failTime))):
		case <-r.Context().Done():
		}
	}
	fail(w, http.StatusUnauthorized, code)
}
