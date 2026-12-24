package portal

import (
	"database/sql"
	"errors"
	"net/http"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

// Une invitation est un lien portail/#invite=<jeton>. Le fragment n'est envoyé à
// aucun serveur : la page le lit et le présente ici, dans le corps des requêtes. Il
// n'apparaît donc dans aucun journal d'accès, et un logiciel qui visite le lien,
// comme le font des messageries, ne consomme rien.

// invited renvoie le membre à qui token est destiné ; en cas de refus, la réponse
// est écrite.
func (p *Portal) invited(w http.ResponseWriter, r *http.Request, token string) (store.Member, bool) {
	m, err := p.store.InvitedMember(r.Context(), auth.HashToken(token), p.now())
	if err != nil {
		p.inviteError(w, err)
	}
	return m, err == nil
}

// inviteError répond à une invitation refusée.
func (p *Portal) inviteError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusNotFound, "invite_invalid")
		return
	}
	internalError(w, err)
}

// invite dit à qui l'invitation est destinée, sans la consommer.
func (p *Portal) invite(w http.ResponseWriter, r *http.Request) {
	var in struct{ Token string }
	if !sameOrigin(w, r) || !readJSON(w, r, &in) {
		return
	}
	if m, ok := p.invited(w, r, in.Token); ok {
		writeJSON(w, http.StatusOK, map[string]string{"name": m.Name, "displayName": m.DisplayName})
	}
}

// acceptInvite consomme l'invitation token : write enregistre le moyen de connexion
// choisi, les sessions ouvertes sont fermées et le membre est connecté.
func (p *Portal) acceptInvite(w http.ResponseWriter, r *http.Request, m store.Member, token string, passkey bool, write func(*sql.Tx) error) {
	err := p.openSession(w, r, m, passkey, false, func(tx *sql.Tx) error {
		if _, err := store.UseInvite(r.Context(), tx, auth.HashToken(token), p.now()); err != nil {
			return err
		}
		if err := write(tx); err != nil {
			return err
		}
		return store.CloseMemberSessions(tx, m.ID, 0)
	})
	if errors.Is(err, errTooMany) {
		passkeyError(w, err)
		return
	}
	if err != nil {
		p.inviteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// invitePassword donne au membre invité le mot de passe qu'il a choisi.
func (p *Portal) invitePassword(w http.ResponseWriter, r *http.Request) {
	var in struct{ Token, Password string }
	if !sameOrigin(w, r) || !readJSON(w, r, &in) {
		return
	}
	// Vérifiée avant le calcul, coûteux, que n'importe qui pourrait sinon demander.
	m, ok := p.invited(w, r, in.Token)
	if !ok {
		return
	}
	hash, ok := p.newPassword(w, in.Password)
	if !ok {
		return
	}
	p.acceptInvite(w, r, m, in.Token, false, func(tx *sql.Tx) error { return store.SetMemberPassword(tx, m.ID, hash) })
}
