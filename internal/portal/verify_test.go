package portal

import (
	"database/sql"
	"net/http"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// selected réserve l'hôte à des groupes et des membres.
func selected(groups []string, members ...int64) func(*host.Host) {
	return func(h *host.Host) {
		h.Access, h.AccessGroups, h.AccessMembers = host.AccessSelected, groups, members
	}
}

// TestVerifyAnonymous : une page renvoie vers la connexion, le reste reçoit 401.
func TestVerifyAnonymous(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	w := b.browser()
	resp := w.page("a.fr", "/x?y=1")
	b.status(resp, 302)
	if l := resp.Header.Get("Location"); !strings.HasPrefix(l, "https://auth.a.fr/go?") || !strings.Contains(l, "to=https%3A%2F%2Fa.fr%2Fx%3Fy%3D1") {
		t.Fatal(l)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal(resp.Header)
	}
	b.status(w.send(RoleVerify, "HEAD", "a.fr", "/", "", "Accept", "text/html"), 302)
	for _, headers := range [][]string{
		nil, {"Accept", "application/json"}, {"Sec-Fetch-Mode", "cors", "Accept", "text/html"}, {"Sec-Fetch-Mode", "websocket"},
	} {
		b.status(w.send(RoleVerify, "GET", "a.fr", "/", "", headers...), 401)
	}
	b.status(w.send(RoleVerify, "POST", "a.fr", "/", "", "Sec-Fetch-Mode", "navigate", "Accept", "text/html"), 401)
}

// TestVerifyIdentity : le site apprend qui est connecté.
func TestVerifyIdentity(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	resp := b.open("alice", "a.fr").page("a.fr", "/")
	for name, want := range map[string]string{"Remote-User": "alice", "Remote-Name": "alice", "Remote-Email": "alice@a.fr", "Remote-Groups": "famille"} {
		if got := resp.Header.Get(name); got != want {
			t.Errorf("%s : %q", name, got)
		}
	}
}

// TestVerifyRules : qui entre, selon la règle du site.
func TestVerifyRules(t *testing.T) {
	b := newBench(t)
	bob := b.member("bob", "amis")
	b.host("tous.fr", nil)
	b.host("famille.fr", selected([]string{"Famille"}))
	b.host("bob.fr", selected(nil, bob.ID))
	b.host("personne.fr", selected([]string{"vide"}))
	b.host("cle.fr", func(h *host.Host) { h.AccessPasskey = true })
	for user, rules := range map[string]map[string]int{
		"alice": {"tous.fr": 200, "famille.fr": 200, "bob.fr": 403, "personne.fr": 403},
		"bob":   {"tous.fr": 200, "famille.fr": 403, "bob.fr": 200, "personne.fr": 403},
	} {
		w := b.browser()
		b.status(w.login(user, password), 200)
		for site, want := range rules {
			body := b.status(w.follow(w.page(site, "/")), want)
			if want == 403 && !strings.Contains(body, user) {
				t.Errorf("%s sur %s : la page ne dit pas qui est connecté", user, site)
			}
		}
		// Un mot de passe ne suffit pas : la page de connexion demande la passkey.
		resp := w.page("cle.fr", "/")
		b.status(resp, 302)
		resp = w.send(RolePortal, "GET", portalName, strings.TrimPrefix(resp.Header.Get("Location"), "https://"+portalName), "")
		b.status(resp, 302)
		if l := resp.Header.Get("Location"); !strings.Contains(l, "need=passkey") {
			t.Error(l)
		}
	}
}

// TestVerifyRuleChange : un site qui change de règle ferme sa porte à ceux qui
// étaient entrés.
func TestVerifyRuleChange(t *testing.T) {
	b := newBench(t)
	h := b.host("a.fr", nil)
	w := b.open("alice", "a.fr")
	h.Access, h.AccessGroups = host.AccessSelected, []string{"amis"}
	b.write(func(tx *sql.Tx) error { return store.UpdateHost(tx, &h) })
	b.status(w.page("a.fr", "/"), 403)
	b.status(w.send(RoleVerify, "POST", "a.fr", "/", ""), 403)
	h.AccessGroups, h.AccessPasskey = []string{"famille"}, true
	b.write(func(tx *sql.Tx) error { return store.UpdateHost(tx, &h) })
	b.status(w.page("a.fr", "/"), 302)
	b.status(w.send(RoleVerify, "POST", "a.fr", "/", ""), 401)
}

// TestVerifyForeignCookie : le cookie d'un site, ou du portail, ne vaut rien
// ailleurs.
func TestVerifyForeignCookie(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	b.host("b.fr", nil)
	w := b.open("alice", "a.fr")
	w.jar["b.fr"] = w.jar["a.fr"]
	b.status(w.send(RoleVerify, "GET", "b.fr", "/", ""), 401)
	w.jar["b.fr"] = map[string]string{SiteCookie: w.jar[portalName][PortalCookie]}
	b.status(w.send(RoleVerify, "GET", "b.fr", "/", ""), 401)
	w.jar[portalName] = map[string]string{PortalCookie: w.jar["a.fr"][SiteCookie]}
	b.status(w.send(RolePortal, "GET", portalName, "/api/me", ""), 401)
}

// TestVerifyExpiry : la session s'arrête sans visite, et de toute façon après sa
// durée maximale.
func TestVerifyExpiry(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	w := b.open("alice", "a.fr")
	b.now = b.now.Add(23 * time.Hour)
	b.status(w.page("a.fr", "/"), 200) // la visite repousse l'échéance
	b.now = b.now.Add(23 * time.Hour)
	b.status(w.page("a.fr", "/"), 200)
	b.now = b.now.Add(25 * time.Hour)
	b.status(w.page("a.fr", "/"), 302)

	w = b.open("alice", "a.fr")
	for range 7*24 - 1 {
		b.now = b.now.Add(time.Hour)
		b.status(w.page("a.fr", "/"), 200)
	}
	b.now = b.now.Add(time.Hour)
	b.status(w.page("a.fr", "/"), 302)
}

// TestVerifyRemember : « Rester connecté » tient 30 jours, même sans visite.
func TestVerifyRemember(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	w := b.browser()
	resp := w.send(RolePortal, "POST", portalName, "/api/login", `{"name":"alice","password":"`+password+`","remember":true}`, "Origin", "https://"+portalName)
	b.status(resp, 200)
	if c := resp.Cookies()[0]; c.MaxAge != 30*24*3600 {
		t.Fatal(c)
	}
	b.status(w.follow(w.page("a.fr", "/")), 200)
	b.now = b.now.Add(29 * 24 * time.Hour)
	b.status(w.page("a.fr", "/"), 200)
	b.now = b.now.Add(24 * time.Hour)
	b.status(w.page("a.fr", "/"), 302)
}

// TestVerifyLosesAccess : un membre supprimé, désactivé ou retiré de son groupe
// perd l'accès aux sites déjà ouverts, à la requête suivante.
func TestVerifyLosesAccess(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", selected([]string{"famille"}))
	for name, change := range map[string]func(*sql.Tx, *store.Member) error{
		"supprimé":  func(tx *sql.Tx, m *store.Member) error { return store.DeleteMember(tx, m.ID, m.Version) },
		"désactivé": func(tx *sql.Tx, m *store.Member) error { m.Enabled = false; return store.UpdateMember(tx, m) },
		"retiré":    func(tx *sql.Tx, m *store.Member) error { m.Groups = nil; return store.UpdateMember(tx, m) },
	} {
		m := b.member("m"+map[string]string{"supprimé": "1", "désactivé": "2", "retiré": "3"}[name], "famille")
		w := b.open(m.Name, "a.fr")
		b.write(func(tx *sql.Tx) error { return change(tx, &m) })
		if resp := w.send(RoleVerify, "GET", "a.fr", "/", ""); resp.StatusCode != 401 && resp.StatusCode != 403 {
			t.Errorf("%s : %d", name, resp.StatusCode)
		}
	}
}

// TestVerifyBroken : base illisible, hôte inconnu ou redevenu public, la réponse
// n'est jamais un accord.
func TestVerifyBroken(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	w := b.open("alice", "a.fr")
	b.sites["inconnu.fr"] = 99
	b.status(w.page("inconnu.fr", "/"), 403)
	b.db.Close()
	b.now = b.now.Add(viewTime) // au plus tard, quand la mémoire est périmée
	b.status(w.page("a.fr", "/"), 503)
}

// TestVerifyMemory : tant que rien ne change, une session vérifiée n'est pas
// relue ; le moindre changement l'oublie, une fermeture comprise.
func TestVerifyMemory(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	w := b.open("alice", "a.fr")
	b.status(w.page("a.fr", "/"), 200)
	before := b.p.view()
	b.status(w.page("a.fr", "/"), 200)
	if b.p.view() != before {
		t.Fatal("mémoire refaite sans raison")
	}
	b.status(w.send(RolePortal, "POST", portalName, "/api/logout", "", "Origin", "https://"+portalName), 200)
	b.status(w.page("a.fr", "/"), 302)
	if b.p.view() == before {
		t.Fatal("mémoire gardée après un changement")
	}
}

// TestExemptPaths : seuls les chemins écrits exactement sont ouverts, sans
// transmettre d'identité.
func TestExemptPaths(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", func(h *host.Host) { h.AccessPaths = []string{"/api/", "/hook/x/"} })
	w := b.browser()
	for uri, want := range map[string]int{
		"/api/": 200, "/api/v1?x=../y%2f": 200, "/hook/x": 200, "/hook/x/": 200, "/api/caf%C3%A9": 200, "/api": 200,
		"/": 401, "/apix": 401, "/API/": 401, "/hook/": 401, "/hook/xy": 401,
		"/api/../admin": 401, "/api/..": 401, "/api/%2e%2e/admin": 401, "/api/%2E%2e/admin": 401, "/api/.%2e/admin": 401, "//api/": 401, "/api//admin": 401, "/api/a%2f..%2fadmin": 401,
		"/api/%5c..%5cadmin": 401, `/api/\..\admin`: 401, "/api/..;/admin": 401, "/api/;x": 401, "/api/%3bx": 401, "/api/%00": 401, "/x/../api/": 401,
		"/api/%252e%252e/admin": 401, "/%61pi/": 401, "http://a.fr/api/": 401, "/api/./x": 401, "/api/%2e/x": 401,
	} {
		resp := w.send(RoleVerify, "GET", "a.fr", uri, "")
		if resp.StatusCode != want {
			t.Errorf("%s : %d", uri, resp.StatusCode)
		}
	}
	opened := b.open("alice", "a.fr")
	if resp := opened.send(RoleVerify, "GET", "a.fr", "/api/", ""); resp.StatusCode != http.StatusOK || resp.Header.Get("Remote-User") != "" {
		t.Fatal(resp.StatusCode, resp.Header)
	}
}
