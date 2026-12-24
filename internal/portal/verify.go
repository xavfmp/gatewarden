package portal

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"gatewarden/internal/auth"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// verdict est la décision d'une règle d'accès.
type verdict int

// Décisions possibles.
const (
	denied      verdict = iota // connecté, mais pas admis
	needPasskey                // admis, à condition de se connecter par passkey
	admitted
)

// judge applique la règle de h à la session v.
func judge(h host.Host, v visit) verdict {
	switch h.Access {
	case host.AccessMembers:
	case host.AccessSelected:
		inGroup := slices.ContainsFunc(v.Member.Groups, func(g string) bool {
			return slices.ContainsFunc(h.AccessGroups, func(allowed string) bool { return strings.EqualFold(g, allowed) })
		})
		if !inGroup && !slices.Contains(h.AccessMembers, v.Member.ID) {
			return denied
		}
	default:
		return denied
	}
	if h.AccessPasskey && !v.Passkey {
		return needPasskey
	}
	return admitted
}

// verify répond à Caddy : 200 et l'identité du membre s'il peut ouvrir le site,
// sinon la réponse à donner au visiteur. Il ne lit que les en-têtes posés par
// Caddy : l'adresse de la requête elle-même a pu recevoir ses paramètres.
func (p *Portal) verify(w http.ResponseWriter, r *http.Request) {
	id, uri := hostID(r), r.Header.Get("X-Forwarded-Uri")
	view := p.view()
	h, err := view.host(r, p, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internalError(w, err)
		return
	}
	if err != nil || !h.Enabled || !h.Protected() {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	if exempt(h.AccessPaths, uri) {
		return // 200, sans identité
	}
	v, err := view.site(r, p, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internalError(w, err)
		return
	}
	if err == nil {
		switch judge(h, v) {
		case admitted:
			w.Header().Set("Remote-User", v.Member.Name)
			w.Header().Set("Remote-Name", v.Member.DisplayName)
			w.Header().Set("Remote-Email", v.Member.Email)
			w.Header().Set("Remote-Groups", strings.Join(v.Member.Groups, ","))
			return
		case denied:
			if !isPage(r) {
				fail(w, http.StatusForbidden, "forbidden")
				return
			}
			p.deny(w, r, v, "https://"+siteName(r)+uri)
			return
		}
	}
	if !isPage(r) {
		// Une application ou un script ne saurait que faire d'une page de connexion.
		fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	p.sendToPortal(w, r, uri)
}

// isPage dit si le visiteur ouvre une page, par opposition à ce qu'elle charge.
func isPage(r *http.Request) bool {
	if m := r.Header.Get("X-Forwarded-Method"); m != http.MethodGet && m != http.MethodHead {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// ambiguous est ce qu'un chemin exempté ne peut pas contenir : la cible pourrait y
// lire un autre chemin que nous.
var ambiguous = []string{"..", "//", "/./", ";", `\`, "%2e", "%2f", "%5c", "%3b", "%25", "%0", "%1", "%7f"}

// exempt dit si uri, telle que le visiteur l'a écrite, est sous un des chemins
// ouverts à tous. « /api/ » ouvre aussi « /api ».
func exempt(paths []string, uri string) bool {
	path, _, _ := strings.Cut(uri, "?")
	lower := strings.ToLower(path)
	if slices.ContainsFunc(ambiguous, func(s string) bool { return strings.Contains(lower, s) }) || strings.HasSuffix(path, "/.") {
		return false
	}
	return slices.ContainsFunc(paths, func(p string) bool { return strings.HasPrefix(path+"/", p) })
}

// sendToPortal envoie le visiteur se connecter, puis revenir à uri. Le cookie
// d'état lie ce trajet à son navigateur ; celui qui existe resert, pour que
// plusieurs onglets aboutissent.
func (p *Portal) sendToPortal(w http.ResponseWriter, r *http.Request, uri string) {
	portal, err := p.name(r)
	if err != nil {
		internalError(w, err)
		return
	}
	state := cookie(r, StateCookie)
	if len(state) != len(auth.NewToken()) {
		state = auth.NewToken()
	}
	setCookie(w, StateCookie, state, 3600)
	q := url.Values{"to": {"https://" + siteName(r) + uri}, "state": {auth.HashToken(state)}}
	http.Redirect(w, r, "https://"+portal+"/go?"+q.Encode(), http.StatusFound)
}

// name renvoie le nom du portail.
func (p *Portal) name(r *http.Request) (string, error) {
	hosts, err := p.store.ListHosts(r.Context())
	if err != nil {
		return "", err
	}
	for _, h := range hosts {
		if h.Kind == host.KindPortal && h.Enabled {
			return h.Domains[0], nil
		}
	}
	return "", errors.New("aucun portail actif")
}
