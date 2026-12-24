package portal

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/host"
)

// code renvoie l'adresse d'échange obtenue par w, connecté, pour ouvrir le site.
func (w *browser) code(name, uri string) string {
	w.b.t.Helper()
	resp := w.page(name, uri)
	w.b.status(resp, 302)
	resp = w.send(RolePortal, "GET", portalName, strings.TrimPrefix(resp.Header.Get("Location"), "https://"+portalName), "")
	w.b.status(resp, 302)
	l := resp.Header.Get("Location")
	if !strings.HasPrefix(l, "https://"+name+"/.gatewarden/auth?code=") {
		w.b.t.Fatal(l)
	}
	return strings.TrimPrefix(l, "https://"+name)
}

// TestHandoff : après une seule connexion, chaque site s'ouvre et l'on revient à
// l'adresse demandée.
func TestHandoff(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	b.host("*.b.org", nil)
	b.sites["x.b.org"] = b.sites["*.b.org"]
	w := b.browser()
	b.status(w.login("alice", password), 200)
	for _, name := range []string{"a.fr", "x.b.org"} {
		resp := w.send(RoleSite, "GET", name, w.code(name, "/a%2fb?c=d&e"), "")
		b.status(resp, 303)
		if l := resp.Header.Get("Location"); l != "https://"+name+"/a%2fb?c=d&e" {
			t.Fatal(l)
		}
		b.status(w.page(name, "/"), 200)
	}
}

// TestHandoffAbuse : un code volé, rejoué, périmé ou présenté ailleurs n'ouvre
// rien.
func TestHandoffAbuse(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	b.host("b.fr", nil)
	alice, victim := b.browser(), b.browser()
	b.status(alice.login("alice", password), 200)
	victim.page("a.fr", "/")
	victim.page("b.fr", "/")

	// Attirer la victime sur le compte de l'attaquant : son navigateur n'a pas
	// demandé ce code.
	stolen := alice.code("a.fr", "/")
	b.status(victim.send(RoleSite, "GET", "a.fr", stolen, ""), 400)
	b.status(alice.send(RoleSite, "GET", "a.fr", stolen, ""), 400) // brûlé

	b.status(alice.send(RoleSite, "GET", "b.fr", alice.code("a.fr", "/"), ""), 400)

	late := alice.code("a.fr", "/")
	b.now = b.now.Add(61 * time.Second)
	b.status(alice.send(RoleSite, "GET", "a.fr", late, ""), 400)

	// La session fermée entre-temps emporte ses codes.
	orphan := alice.code("a.fr", "/")
	b.status(alice.send(RolePortal, "POST", portalName, "/api/logout", "", "Origin", "https://"+portalName), 200)
	b.status(alice.send(RoleSite, "GET", "a.fr", orphan, ""), 400)
	b.status(alice.page("a.fr", "/"), 302)
}

// TestHandoffNoState : l'empreinte d'un cookie absent est connue de tous ; elle ne
// connecte pas une victime sans cookie au compte de l'attaquant.
func TestHandoffNoState(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	attacker, victim := b.browser(), b.browser()
	b.status(attacker.login("alice", password), 200)
	empty := auth.HashToken("")
	b.status(attacker.send(RolePortal, "GET", portalName, "/go?"+url.Values{"to": {"https://a.fr/"}, "state": {empty}}.Encode(), ""), 400)

	code, _ := b.p.codes.add(grant{sessionID: 1, hostID: 1, name: "a.fr", uri: "/", state: empty})
	b.status(victim.send(RoleSite, "GET", "a.fr", "/.gatewarden/auth?code="+code, ""), 400)
	b.status(victim.page("a.fr", "/"), 302)
}

// TestHandoffOnce : deux échanges simultanés du même code, un seul réussit.
func TestHandoffOnce(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	w := b.browser()
	b.status(w.login("alice", password), 200)
	code := w.code("a.fr", "/")
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		copied := b.browser()
		copied.jar["a.fr"] = map[string]string{StateCookie: w.jar["a.fr"][StateCookie]}
		wg.Go(func() {
			if copied.send(RoleSite, "GET", "a.fr", code, "").StatusCode == http.StatusSeeOther {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatal(ok.Load())
	}
}

// TestHandoffTabs : deux onglets ouverts avant la connexion aboutissent tous deux.
func TestHandoffTabs(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	w := b.browser()
	first, second := w.page("a.fr", "/1"), w.page("a.fr", "/2")
	b.status(w.login("alice", password), 200)
	b.status(w.follow(first), 200)
	b.status(w.follow(second), 200)
}

// TestHandoffWithoutCookies : un navigateur qui refuse les cookies du site reçoit
// une explication, pas une boucle.
func TestHandoffWithoutCookies(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	w := b.browser()
	b.status(w.login("alice", password), 200)
	w.noCookies = true
	if body := b.status(w.follow(w.page("a.fr", "/")), 400); !strings.Contains(body, "cookies") {
		t.Fatal(body)
	}
}

// TestGoTarget : on ne revient que vers un site réservé, jamais ailleurs.
func TestGoTarget(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	b.host("public.fr", func(h *host.Host) { h.Protection = host.DefaultProtection() })
	b.host("off.fr", func(h *host.Host) { h.Enabled = false })
	w := b.browser()
	b.status(w.login("alice", password), 200)
	state := strings.Repeat("a", 64)
	for _, to := range []string{"", "https://evil.fr/", "http://a.fr/", "https://a.fr.evil.fr/", "https://a.fr@evil.fr/", "https://evil.fr@a.fr/", "https://a.fr:8443/", "//a.fr/",
		"https://public.fr/", "https://off.fr/", "https://" + portalName + "/", "https://a.fr", "https://a.fr//evil.fr", `https://a.fr/\evil.fr`, "https://a.fr\\@evil.fr/", "javascript:alert(1)", "https://x.a.fr/"} {
		resp := w.send(RolePortal, "GET", portalName, "/go?"+url.Values{"to": {to}, "state": {state}}.Encode(), "")
		if resp.StatusCode != 400 {
			t.Errorf("%q : %d %s", to, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	b.status(w.send(RolePortal, "GET", portalName, "/go?to=https://a.fr/&state=court", ""), 400)
	b.status(w.send(RolePortal, "GET", portalName, "/go?to=https://a.fr/&state="+state, ""), 302)
	// Sans état, on repart du site : c'est lui qui le pose.
	resp := w.send(RolePortal, "GET", portalName, "/go?to=https://a.fr/x", "")
	b.status(resp, 302)
	if l := resp.Header.Get("Location"); l != "https://a.fr/x" {
		t.Fatal(l)
	}
}

// TestSiteLogout : se déconnecter d'un site ferme la session partout, mais un
// autre site ne peut pas le faire à notre place.
func TestSiteLogout(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	b.host("b.fr", nil)
	w := b.open("alice", "a.fr")
	b.status(w.follow(w.page("b.fr", "/")), 200)
	if body := b.status(w.send(RoleSite, "GET", "a.fr", "/.gatewarden/logout", ""), 200); !strings.Contains(body, "<form") {
		t.Fatal(body)
	}
	b.status(w.page("a.fr", "/"), 200)
	b.status(w.send(RoleSite, "POST", "a.fr", "/.gatewarden/logout", "", "Origin", "https://evil.fr"), 403)
	b.status(w.send(RoleSite, "POST", "a.fr", "/.gatewarden/logout", ""), 403)
	b.status(w.send(RoleSite, "POST", "a.fr", "/.gatewarden/logout", "", "Origin", "https://a.fr"), 200)
	for _, name := range []string{"a.fr", "b.fr"} {
		b.status(w.page(name, "/"), 302)
	}
}
