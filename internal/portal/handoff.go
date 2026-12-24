package portal

import (
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// Ouverture d'un site, une fois connecté sur le portail :
//
//  1. le site, sans session, pose le cookie d'état et renvoie vers
//     portail/go?to=<adresse>&state=<empreinte de ce cookie> ;
//  2. le portail vérifie la session et la règle du site, puis renvoie vers
//     site/.gatewarden/auth?code=<code> ;
//  3. le site échange le code contre son cookie, si l'empreinte est celle de son
//     cookie d'état : un code obtenu par quelqu'un d'autre ne sert à rien.

const (
	codeTime = time.Minute
	maxCodes = 10000 // borne la mémoire ; seul un membre connecté obtient un code
)

// grant est ce qu'un code permet d'ouvrir.
type grant struct {
	sessionID, hostID int64
	name, uri         string // site et adresse demandés
	state             string // empreinte du cookie d'état
	expires           time.Time
}

// codes garde les codes en attente, par empreinte. En mémoire : ils durent une
// minute, et un redémarrage n'oblige qu'à recharger la page.
type codes struct {
	now func() time.Time
	mu  sync.Mutex
	m   map[string]grant
}

// newCodes crée un ensemble vide utilisant l'horloge now.
func newCodes(now func() time.Time) *codes { return &codes{now: now, m: map[string]grant{}} }

// add renvoie un code pour g, ou false s'il y en a trop.
func (c *codes) add(g grant) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, old := range c.m {
		if !now.Before(old.expires) {
			delete(c.m, k)
		}
	}
	if len(c.m) >= maxCodes {
		return "", false
	}
	g.expires = now.Add(codeTime)
	code := auth.NewToken()
	c.m[auth.HashToken(code)] = g
	return code, true
}

// take consomme code : il ne sert qu'une fois, même refusé ensuite.
func (c *codes) take(code string) (grant, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := auth.HashToken(code)
	g, ok := c.m[key]
	delete(c.m, key)
	return g, ok && c.now().Before(g.expires)
}

// stateRE est la forme d'une empreinte de cookie d'état.
var stateRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// noState est l'empreinte d'un cookie absent : tout le monde la connaît, elle ne lie
// donc un code à aucun navigateur.
var noState = auth.HashToken("")

// target lit l'adresse de retour to et renvoie le site réservé qu'elle désigne. Un
// lien vers le portail ne doit jamais servir à envoyer quelqu'un ailleurs.
func (p *Portal) target(r *http.Request, to string) (h host.Host, name, uri string, ok bool, err error) {
	rest, https := strings.CutPrefix(to, "https://")
	i := strings.IndexByte(rest, '/')
	if !https || i <= 0 || strings.ContainsAny(to, "\\\r\n\t") || len(to) > 8192 {
		return h, "", "", false, nil
	}
	name, uri = rest[:i], rest[i:]
	// L'adresse est relue par la bibliothèque standard, qui doit y voir le même nom.
	if u, err := url.Parse(to); err != nil || u.Host != name || u.User != nil || strings.HasPrefix(uri, "//") {
		return h, "", "", false, nil
	}
	hosts, err := p.store.ListHosts(r.Context())
	if err != nil {
		return h, "", "", false, err
	}
	// Comme Caddy : un nom exact l'emporte sur un joker.
	find := func(match func(string) bool) int {
		return slices.IndexFunc(hosts, func(h host.Host) bool { return h.Enabled && slices.ContainsFunc(h.Domains, match) })
	}
	found := find(func(d string) bool { return d == name })
	if found < 0 {
		found = find(func(d string) bool { return host.Covers(d, name) })
	}
	if found < 0 || !hosts[found].Protected() {
		return h, "", "", false, nil
	}
	return hosts[found], name, uri, true, nil
}

// goTo ouvre au membre connecté le site demandé ; sans session, il affiche la page
// de connexion, qui reviendra ici.
func (p *Portal) goTo(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	to, state := q.Get("to"), q.Get("state")
	h, name, uri, ok, err := p.target(r, to)
	if err != nil {
		internalError(w, err)
		return
	}
	if !ok || state == noState || (state != "" && !stateRE.MatchString(state)) {
		message(w, r, http.StatusBadRequest, "badLink", pageData{})
		return
	}
	if state == "" { // retour après un changement de compte : le site pose l'état
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusFound)
		return
	}
	v, err := p.portalVisit(r)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internalError(w, err)
		return
	}
	back := url.Values{"to": {to}, "state": {state}}
	if err != nil {
		http.Redirect(w, r, "https://"+siteName(r)+"/?"+back.Encode(), http.StatusFound)
		return
	}
	switch judge(h, v) {
	case denied:
		p.deny(w, r, v, to)
		return
	case needPasskey:
		back.Set("need", "passkey")
		http.Redirect(w, r, "https://"+siteName(r)+"/?"+back.Encode(), http.StatusFound)
		return
	}
	code, ok := p.codes.add(grant{sessionID: v.ID, hostID: h.ID, name: name, uri: uri, state: state})
	if !ok {
		fail(w, http.StatusServiceUnavailable, "busy")
		return
	}
	http.Redirect(w, r, "https://"+name+host.PortalPath+"auth?code="+code, http.StatusFound)
}

// site sert les adresses que le portail se réserve sur un site. Le chemin est
// comparé tel quel : le filtre de Caddy est plus large que lui.
func (p *Portal) site(w http.ResponseWriter, r *http.Request) {
	path, _, _ := strings.Cut(r.RequestURI, "?")
	switch {
	case path == host.PortalPath+"auth" && r.Method == http.MethodGet:
		p.exchange(w, r)
	case path == host.PortalPath+"logout" && r.Method == http.MethodGet:
		message(w, r, http.StatusOK, "logout", pageData{})
	case path == host.PortalPath+"logout" && r.Method == http.MethodPost:
		p.siteLogout(w, r)
	default:
		http.NotFound(w, r)
	}
}

// exchange échange un code contre le cookie du site.
func (p *Portal) exchange(w http.ResponseWriter, r *http.Request) {
	g, ok := p.codes.take(r.URL.Query().Get("code"))
	state := auth.HashToken(cookie(r, StateCookie))
	if !ok || state == noState || g.hostID != hostID(r) || g.name != siteName(r) || subtle.ConstantTimeCompare([]byte(state), []byte(g.state)) != 1 {
		message(w, r, http.StatusBadRequest, "badCode", pageData{})
		return
	}
	token := auth.NewToken()
	err := p.store.Tx(r.Context(), func(tx *sql.Tx) error {
		return store.OpenSite(tx, auth.HashToken(token), g.sessionID, g.hostID, p.now())
	})
	if errors.Is(err, store.ErrNotFound) { // session fermée entre-temps
		message(w, r, http.StatusBadRequest, "badCode", pageData{})
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	s, _, err := p.store.SiteSession(r.Context(), auth.HashToken(token), g.hostID, p.now())
	if err != nil {
		internalError(w, err)
		return
	}
	setCookie(w, SiteCookie, token, p.siteMaxAge(s))
	// Écrite telle quelle : http.Redirect réécrirait l'adresse demandée.
	w.Header().Set("Location", "https://"+g.name+g.uri)
	w.WriteHeader(http.StatusSeeOther)
}

// siteLogout ferme la session partout, à la demande d'une page de ce site.
func (p *Portal) siteLogout(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(w, r) {
		return
	}
	v, err := p.siteVisit(r, hostID(r))
	if err == nil {
		err = p.store.CloseMemberSession(r.Context(), v.ID)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internalError(w, err)
		return
	}
	setCookie(w, SiteCookie, "", -1)
	// Pas de redirection : form-action l'interdirait vers un autre nom.
	message(w, r, http.StatusOK, "loggedOut", pageData{})
}

// deny explique à un membre connecté qu'il n'est pas admis sur le site to, et lui
// propose un autre compte.
func (p *Portal) deny(w http.ResponseWriter, r *http.Request, v visit, to string) {
	portal, err := p.name(r)
	if err != nil {
		internalError(w, err)
		return
	}
	message(w, r, http.StatusForbidden, "denied", pageData{Name: v.Member.Name, Link: "https://" + portal + "/?" + url.Values{"switch": {"1"}, "to": {to}}.Encode()})
}
