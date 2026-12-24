package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// inviteTime est la durée d'un lien d'invitation.
const inviteTime = 72 * time.Hour

// Refus propres aux membres.
var (
	errNeedsPortal    = errors.New("aucun portail")
	errMemberDisabled = errors.New("membre désactivé")
	errLDAPMember     = errors.New("membre géré par l'annuaire")
)

// memberRoutes déclare la gestion des membres et du portail.
func (rt *router) memberRoutes() {
	rt.mux.HandleFunc("GET /api/members", rt.requireUser(rt.listMembers))
	rt.mux.HandleFunc("POST /api/members", rt.requireUser(rt.createMember))
	rt.mux.HandleFunc("PUT /api/members/{id}", rt.requireUser(rt.updateMember))
	rt.mux.HandleFunc("DELETE /api/members/{id}", rt.requireUser(rt.deleteMember))
	rt.mux.HandleFunc("POST /api/members/{id}/invite", rt.requireUser(rt.inviteMember))
	rt.mux.HandleFunc("POST /api/members/{id}/logout", rt.requireUser(rt.logoutMember))
	rt.mux.HandleFunc("GET /api/members/{id}/passkeys", rt.requireUser(rt.listPasskeys))
	rt.mux.HandleFunc("DELETE /api/members/{id}/passkeys/{passkey}", rt.requireUser(rt.deletePasskey))
	rt.mux.HandleFunc("GET /api/portal/settings", rt.requireUser(rt.portalSettings))
	rt.mux.HandleFunc("PUT /api/portal/settings", rt.requireUser(rt.savePortalSettings))
}

// memberError traduit une erreur en réponse.
func memberError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNameTaken):
		fail(w, http.StatusConflict, "name_taken")
	case errors.Is(err, errNeedsPortal):
		fail(w, http.StatusConflict, "needs_portal")
	case errors.Is(err, errMemberDisabled):
		fail(w, http.StatusConflict, "member_disabled")
	case errors.Is(err, errLDAPMember):
		fail(w, http.StatusConflict, "ldap_member")
	default:
		hostError(w, err)
	}
}

// memberChange exécute mutate dans une transaction et note action dans le journal,
// au nom et avec le détail que mutate renvoie. Caddy n'est pas concerné : le
// portail lit la base.
func (rt *router) memberChange(r *http.Request, s store.Session, action string, mutate func(*sql.Tx) (auditInfo, error)) error {
	return rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		info, err := mutate(tx)
		if err != nil {
			return err
		}
		return store.AddAudit(tx, rt.config.Now(), s.Email, action, info.Object, info.Detail)
	})
}

// reply répond v, ou l'erreur.
func reply(w http.ResponseWriter, status int, v any, err error) {
	if err != nil {
		memberError(w, err)
		return
	}
	writeJSON(w, status, v)
}

// done est la réponse d'une action qui ne renvoie rien.
var done = map[string]bool{"ok": true}

// listMembers renvoie les membres.
func (rt *router) listMembers(w http.ResponseWriter, r *http.Request, _ store.Session) {
	members, err := rt.service.store.ListMembers(r.Context())
	reply(w, http.StatusOK, members, err)
}

// readMember lit, normalise et valide un membre saisi.
func readMember(w http.ResponseWriter, r *http.Request) (store.Member, bool) {
	m := store.Member{Enabled: true}
	if !readJSON(w, r, &m) {
		return m, false
	}
	m.Source = store.MemberLocal
	m.Normalize()
	if errs := m.Validate(); len(errs) > 0 {
		hostError(w, errInvalid(errs))
		return m, false
	}
	return m, true
}

// createMember ajoute un membre local. Il choisira lui-même son moyen de connexion,
// avec le lien de inviteMember.
func (rt *router) createMember(w http.ResponseWriter, r *http.Request, s store.Session) {
	m, ok := readMember(w, r)
	if !ok {
		return
	}
	var out store.Member
	err := rt.memberChange(r, s, "member.create", func(tx *sql.Tx) (auditInfo, error) {
		if err := store.CreateMember(tx, &m); err != nil {
			return auditInfo{}, err
		}
		var err error
		out, err = store.MemberIn(r.Context(), tx, m.ID)
		return auditInfo{Object: m.Name}, err
	})
	reply(w, http.StatusCreated, out, err)
}

// memberDiff décrit ce qui change de old à new, comme host.Diff.
func memberDiff(old, new store.Member) string {
	var out []string
	add := func(field string, a, b any) {
		if before, after := fmt.Sprint(a), fmt.Sprint(b); before != after {
			out = append(out, fmt.Sprintf("%s: %s → %s", field, before, after))
		}
	}
	add("name", old.Name, new.Name)
	add("displayName", old.DisplayName, new.DisplayName)
	add("email", old.Email, new.Email)
	add("groups", old.Groups, new.Groups)
	add("enabled", old.Enabled, new.Enabled)
	return strings.Join(out, "; ")
}

// updateMember modifie un membre. D'un membre de l'annuaire, on ne peut que
// suspendre l'accès : le reste vient de l'annuaire.
func (rt *router) updateMember(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	m, ok := readMember(w, r)
	if !ok {
		return
	}
	m.ID = id
	var out store.Member
	err := rt.memberChange(r, s, "member.update", func(tx *sql.Tx) (auditInfo, error) {
		old, err := store.MemberIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		if old.Source != store.MemberLocal {
			m.Name, m.DisplayName, m.Email, m.Groups = old.Name, old.DisplayName, old.Email, old.Groups
		}
		if err := store.UpdateMember(tx, &m); err != nil {
			return auditInfo{}, err
		}
		out, err = store.MemberIn(r.Context(), tx, id)
		return auditInfo{m.Name, memberDiff(old, m)}, err
	})
	reply(w, http.StatusOK, out, err)
}

// deleteMember supprime un membre : il perd l'accès à la requête suivante.
func (rt *router) deleteMember(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	version, _ := strconv.Atoi(r.URL.Query().Get("version")) // absente ou fausse : périmée
	err := rt.memberChange(r, s, "member.delete", func(tx *sql.Tx) (auditInfo, error) {
		m, err := store.MemberIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		return auditInfo{Object: m.Name}, store.DeleteMember(tx, id, version)
	})
	reply(w, http.StatusOK, done, err)
}

// portalName renvoie le nom du portail actif, ou errNeedsPortal.
func portalName(ctx context.Context, tx *sql.Tx) (string, error) {
	state, err := store.SnapshotIn(ctx, tx)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(state.Hosts, func(h host.Host) bool { return h.Kind == host.KindPortal && h.Enabled })
	if i < 0 {
		return "", errNeedsPortal
	}
	return state.Hosts[i].Domains[0], nil
}

// inviteMember crée un lien par lequel le membre choisit sa passkey ou son mot de
// passe. Il n'est montré qu'ici ; la base n'en garde que l'empreinte. Le jeton est
// dans le fragment, que les navigateurs n'envoient à aucun serveur.
func (rt *router) inviteMember(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	token, expires := auth.NewToken(), rt.config.Now().Add(inviteTime)
	var url string
	err := rt.memberChange(r, s, "member.invite", func(tx *sql.Tx) (auditInfo, error) {
		m, err := store.MemberIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		if m.Source != store.MemberLocal {
			return auditInfo{}, errLDAPMember
		}
		if !m.Enabled {
			return auditInfo{}, errMemberDisabled
		}
		name, err := portalName(r.Context(), tx)
		if err != nil {
			return auditInfo{}, err
		}
		url = "https://" + name + "/#invite=" + token
		return auditInfo{Object: m.Name}, store.SetInvite(tx, id, auth.HashToken(token), expires)
	})
	reply(w, http.StatusOK, map[string]any{"url": url, "expiresAt": expires.Unix()}, err)
}

// logoutMember ferme toutes les sessions d'un membre.
func (rt *router) logoutMember(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := rt.memberChange(r, s, "member.logout", func(tx *sql.Tx) (auditInfo, error) {
		m, err := store.MemberIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		return auditInfo{Object: m.Name}, store.CloseMemberSessions(tx, id, 0)
	})
	reply(w, http.StatusOK, done, err)
}

// listPasskeys renvoie les passkeys d'un membre valables avec le portail actuel.
func (rt *router) listPasskeys(w http.ResponseWriter, r *http.Request, _ store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var name string
	err := rt.service.store.Tx(r.Context(), func(tx *sql.Tx) (err error) {
		name, err = portalName(r.Context(), tx)
		return err
	})
	if errors.Is(err, errNeedsPortal) {
		writeJSON(w, http.StatusOK, []store.Passkey{})
		return
	}
	if err != nil {
		memberError(w, err)
		return
	}
	list, err := rt.service.store.Passkeys(r.Context(), id, name)
	reply(w, http.StatusOK, list, err)
}

// deletePasskey retire une passkey d'un membre, par exemple après la perte d'un
// téléphone, et ferme ses sessions.
func (rt *router) deletePasskey(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	passkey, _ := strconv.ParseInt(r.PathValue("passkey"), 10, 64)
	err := rt.memberChange(r, s, "member.passkey_delete", func(tx *sql.Tx) (auditInfo, error) {
		m, err := store.MemberIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		return auditInfo{Object: m.Name}, store.DeletePasskey(tx, id, passkey, 0)
	})
	reply(w, http.StatusOK, done, err)
}

// portalSettings renvoie les durées des sessions.
func (rt *router) portalSettings(w http.ResponseWriter, r *http.Request, _ store.Session) {
	p, err := rt.service.store.PortalSettings(r.Context())
	reply(w, http.StatusOK, p, err)
}

// checkDurations signale les durées refusées, en secondes.
func checkDurations(p store.PortalSettings) error {
	const hour, day = 3600, 86400
	for _, d := range []struct {
		field           string
		value, min, max int64
	}{{"idle", p.Idle, hour / 4, 30 * day}, {"lifetime", p.Lifetime, max(hour, p.Idle), 90 * day}, {"remember", p.Remember, p.Lifetime, 365 * day}} {
		if d.value < d.min || d.value > d.max {
			return errInvalid{{Field: d.field, Code: "invalid_duration"}}
		}
	}
	return nil
}

// savePortalSettings remplace les durées ; elles valent pour les sessions à venir.
func (rt *router) savePortalSettings(w http.ResponseWriter, r *http.Request, s store.Session) {
	var p store.PortalSettings
	if !readJSON(w, r, &p) {
		return
	}
	err := checkDurations(p)
	if err == nil {
		err = rt.memberChange(r, s, "portal.settings", func(tx *sql.Tx) (auditInfo, error) {
			return auditInfo{Detail: fmt.Sprintf("idle: %d s; lifetime: %d s; remember: %d s", p.Idle, p.Lifetime, p.Remember)}, store.SavePortalSettings(tx, p)
		})
	}
	p.Version++
	reply(w, http.StatusOK, p, err)
}
