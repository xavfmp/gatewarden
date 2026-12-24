package portal

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

// touchEvery espace les écritures : une visite n'est notée qu'une fois par minute.
const touchEvery = 60

// visit est une session ouverte et son membre.
type visit struct {
	store.MemberSession
	Member store.Member
}

// touch repousse la fin de la session sans visite. Un échec est sans danger : elle
// se fermera seulement plus tôt.
func (p *Portal) touch(r *http.Request, v visit) {
	if now := p.now(); v.Idle > 0 && now.Unix()-v.LastSeen >= touchEvery {
		if err := p.store.TouchMemberSession(r.Context(), v.ID, now); err != nil {
			log.Printf("portail : visite non notée : %v", err)
		}
	}
}

// portalVisit renvoie la session ouverte par le cookie du portail, ou
// store.ErrNotFound.
func (p *Portal) portalVisit(r *http.Request) (visit, error) {
	token := cookie(r, PortalCookie)
	if token == "" {
		return visit{}, store.ErrNotFound
	}
	s, m, err := p.store.PortalSession(r.Context(), auth.HashToken(token), p.now())
	return p.opened(r, visit{s, m}, err)
}

// opened note la visite de la session v et relit son membre dans l'annuaire, s'il
// en vient ; store.ErrNotFound s'il n'y est plus.
func (p *Portal) opened(r *http.Request, v visit, err error) (visit, error) {
	if err != nil {
		return visit{}, err
	}
	p.touch(r, v)
	v.Member, err = p.recheck(r.Context(), v.Member)
	return v, err
}

// siteVisit est portalVisit pour le cookie du site id.
func (p *Portal) siteVisit(r *http.Request, id int64) (visit, error) {
	token := cookie(r, SiteCookie)
	if token == "" {
		return visit{}, store.ErrNotFound
	}
	s, m, err := p.store.SiteSession(r.Context(), auth.HashToken(token), id, p.now())
	return p.opened(r, visit{s, m}, err)
}

// withSession réserve next à un membre connecté. Hors GET et HEAD, la demande doit
// venir d'une page du portail.
func (p *Portal) withSession(next func(http.ResponseWriter, *http.Request, visit)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(w, r) {
			return
		}
		v, err := p.portalVisit(r)
		if errors.Is(err, store.ErrNotFound) {
			fail(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err != nil {
			internalError(w, err)
			return
		}
		next(w, r, v)
	}
}

// sameOrigin dit si la demande vient d'une page servie sous le même nom. Tout
// navigateur envoie Origin avec un POST. En cas de refus, la réponse est écrite.
func sameOrigin(w http.ResponseWriter, r *http.Request) bool {
	if name := siteName(r); name != "" && r.Header.Get("Origin") == "https://"+name {
		return true
	}
	fail(w, http.StatusForbidden, "bad_origin")
	return false
}

// openSession connecte m : une nouvelle session remplace celle du navigateur.
// check, dans la même transaction, refuse si m a changé depuis sa vérification.
func (p *Portal) openSession(w http.ResponseWriter, r *http.Request, m store.Member, passkey, remember bool, check func(*sql.Tx) error) error {
	settings, err := p.store.PortalSettings(r.Context())
	if err != nil {
		return err
	}
	now, token := p.now(), auth.NewToken()
	s := store.MemberSession{TokenHash: auth.HashToken(token), MemberID: m.ID, Passkey: passkey, CreatedAt: now.Unix(),
		Idle: settings.Idle, ExpiresAt: now.Unix() + settings.Lifetime, Agent: truncate(r.UserAgent(), 300)}
	maxAge := 0
	if remember {
		s.Idle, s.ExpiresAt, maxAge = 0, now.Unix()+settings.Remember, int(settings.Remember)
	}
	previous := auth.HashToken(cookie(r, PortalCookie))
	err = p.store.Tx(r.Context(), func(tx *sql.Tx) error {
		if err := check(tx); err != nil {
			return err
		}
		if err := store.CloseSessionToken(tx, previous); err != nil {
			return err
		}
		if _, err := store.CreateMemberSession(tx, s); err != nil {
			return err
		}
		return store.AddAudit(tx, now, m.Name, "member.login", m.Name, r.Header.Get("X-Forwarded-For"))
	})
	if err == nil {
		setCookie(w, PortalCookie, token, maxAge)
	}
	return err
}

// siteMaxAge renvoie la durée du cookie d'un site ouvert par v : celle qui reste
// avec « Rester connecté », sinon 0, jusqu'à la fermeture du navigateur.
func (p *Portal) siteMaxAge(v store.MemberSession) int {
	if v.Idle > 0 {
		return 0
	}
	return max(1, int(time.Unix(v.ExpiresAt, 0).Sub(p.now()).Seconds()))
}

// truncate coupe s à n octets.
func truncate(s string, n int) string { return s[:min(len(s), n)] }

// logout ferme la session, sur le portail et sur tous les sites.
func (p *Portal) logout(w http.ResponseWriter, r *http.Request, v visit) {
	if err := p.store.CloseMemberSession(r.Context(), v.ID); err != nil {
		internalError(w, err)
		return
	}
	setCookie(w, PortalCookie, "", -1)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// me décrit le membre connecté.
func (p *Portal) me(w http.ResponseWriter, _ *http.Request, v visit) {
	writeJSON(w, http.StatusOK, map[string]any{"name": v.Member.Name, "displayName": v.Member.DisplayName, "passkeySession": v.Passkey})
}
