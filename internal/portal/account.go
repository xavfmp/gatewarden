package portal

import (
	"database/sql"
	"errors"
	"net/http"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

// errClosed : la session a été fermée pendant la requête.
var errClosed = errors.New("session fermée")

// recentTime est l'âge maximal, en secondes, d'une connexion qui permet de changer
// un moyen de connexion : une session oubliée ouverte ne suffit pas.
const recentTime = 10 * 60

// account est ce que montre « Mon compte ».
type account struct {
	Name           string          `json:"name"`
	DisplayName    string          `json:"displayName"`
	Source         string          `json:"source"`
	HasPassword    bool            `json:"hasPassword"`
	PasskeySession bool            `json:"passkeySession"` // connexion faite avec une passkey
	Recent         bool            `json:"recent"`         // voir recentTime
	Passkeys       []store.Passkey `json:"passkeys"`
	Sessions       []sessionInfo   `json:"sessions"`
}

// sessionInfo décrit une session ouverte.
type sessionInfo struct {
	Agent     string `json:"agent"`
	CreatedAt int64  `json:"createdAt"`
	LastSeen  int64  `json:"lastSeen"`
	Current   bool   `json:"current"`
}

// recentLogin dit si v est une connexion récente.
func (p *Portal) recentLogin(v visit) bool { return p.now().Unix()-v.CreatedAt < recentTime }

// withRecent réserve next à un membre qui vient de se connecter, et avec une passkey
// s'il en a : sinon, un mot de passe volé suffirait à en ajouter une et à entrer sur
// les sites qui en exigent.
func (p *Portal) withRecent(next func(http.ResponseWriter, *http.Request, visit)) http.HandlerFunc {
	return p.withSession(func(w http.ResponseWriter, r *http.Request, v visit) {
		if !p.recentLogin(v) {
			fail(w, http.StatusForbidden, "needs_recent")
			return
		}
		if v.Member.Passkeys > 0 && !v.Passkey {
			fail(w, http.StatusForbidden, "needs_passkey")
			return
		}
		next(w, r, v)
	})
}

// account décrit le compte du membre connecté.
func (p *Portal) account(w http.ResponseWriter, r *http.Request, v visit) {
	sessions, err := p.store.ListMemberSessions(r.Context(), v.MemberID, p.now())
	if err != nil {
		internalError(w, err)
		return
	}
	name, err := p.name(r)
	if err != nil {
		internalError(w, err)
		return
	}
	passkeys, err := p.store.Passkeys(r.Context(), v.MemberID, name)
	if err != nil {
		internalError(w, err)
		return
	}
	out := account{Name: v.Member.Name, DisplayName: v.Member.DisplayName, Source: v.Member.Source, HasPassword: v.Member.HasPassword,
		PasskeySession: v.Passkey, Recent: p.recentLogin(v), Passkeys: passkeys, Sessions: []sessionInfo{}}
	for _, s := range sessions {
		out.Sessions = append(out.Sessions, sessionInfo{s.Agent, s.CreatedAt, s.LastSeen, s.ID == v.ID})
	}
	writeJSON(w, http.StatusOK, out)
}

// newPassword lit, vérifie et calcule l'empreinte d'un nouveau mot de passe ; en
// cas de refus, la réponse est écrite.
func (p *Portal) newPassword(w http.ResponseWriter, password string) (string, bool) {
	if !auth.ValidPassword(password) {
		fail(w, http.StatusUnprocessableEntity, "weak_password")
		return "", false
	}
	hash, err := p.passwords.Hash(password)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "busy")
		return "", false
	}
	return hash, true
}

// changePassword remplace le mot de passe du membre et ferme ses autres sessions.
func (p *Portal) changePassword(w http.ResponseWriter, r *http.Request, v visit) {
	var in struct{ Password string }
	if !readJSON(w, r, &in) {
		return
	}
	if v.Member.Source != store.MemberLocal {
		fail(w, http.StatusConflict, "ldap_member")
		return
	}
	hash, ok := p.newPassword(w, in.Password)
	if !ok {
		return
	}
	p.change(w, r, v, "member.password", func(tx *sql.Tx) error {
		if err := store.SetMemberPassword(tx, v.MemberID, hash); err != nil {
			return err
		}
		return store.CloseMemberSessions(tx, v.MemberID, v.ID)
	})
}

// closeOthers ferme les autres sessions du membre. Une connexion ancienne suffit :
// ce geste ne fait que retirer des accès.
func (p *Portal) closeOthers(w http.ResponseWriter, r *http.Request, v visit) {
	p.change(w, r, v, "member.logout", func(tx *sql.Tx) error { return store.CloseMemberSessions(tx, v.MemberID, v.ID) })
}

// change exécute write pour le membre connecté, note action dans le journal et
// répond. La session est relue dans la transaction : elle a pu être fermée.
func (p *Portal) change(w http.ResponseWriter, r *http.Request, v visit, action string, write func(*sql.Tx) error) {
	err := p.store.Tx(r.Context(), func(tx *sql.Tx) error {
		if err := store.SessionOpen(tx, v.ID); errors.Is(err, store.ErrNotFound) {
			return errClosed
		} else if err != nil {
			return err
		}
		if err := write(tx); err != nil {
			return err
		}
		return store.AddAudit(tx, p.now(), v.Member.Name, action, v.Member.Name, "")
	})
	switch {
	case errors.Is(err, errClosed):
		fail(w, http.StatusUnauthorized, "unauthorized")
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found")
	case err != nil:
		passkeyError(w, err)
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
