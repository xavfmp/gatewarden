package portal

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

// post envoie body à une route du portail, comme le ferait sa page.
func (w *browser) post(path, body string) *http.Response {
	return w.send(RolePortal, "POST", portalName, path, body, "Origin", "https://"+portalName)
}

// refused vérifie le code de resp et son erreur.
func (b *bench) refused(resp *http.Response, status int, code string) {
	b.t.Helper()
	if body := b.status(resp, status); !strings.Contains(body, `"`+code+`"`) {
		b.t.Fatalf("%s au lieu de %s", body, code)
	}
}

// account lit « Mon compte ».
func (w *browser) account() (out account) {
	w.b.t.Helper()
	body := w.b.status(w.send(RolePortal, "GET", portalName, "/api/account", ""), 200)
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		w.b.t.Fatal(err)
	}
	return out
}

// invite crée une invitation pour le membre id et renvoie son jeton.
func (b *bench) invite(id int64) string {
	token := auth.NewToken()
	b.write(func(tx *sql.Tx) error { return store.SetInvite(tx, id, auth.HashToken(token), b.now.Add(72*time.Hour)) })
	return token
}

// TestPortalServesOnlyItsFiles : le portail est public ; il ne sert que ses pages.
func TestPortalServesOnlyItsFiles(t *testing.T) {
	b := newBench(t)
	b.p = New(b.db, Config{Now: b.p.now, Static: fstest.MapFS{
		"portal.html":      {Data: []byte("<title>portail</title>")},
		"assets/portal.js": {Data: []byte("let a")},
		"secret.txt":       {Data: []byte("non")},
	}})
	w := b.browser()
	get := func(uri string) *http.Response { return w.send(RolePortal, "GET", portalName, uri, "") }
	resp := get("/?to=x")
	if body := b.status(resp, 200); !strings.Contains(body, "portail") {
		t.Fatal(body)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("%s absent de %s", want, csp)
		}
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal(resp.Header)
	}
	if got := get("/assets/portal.js"); b.status(got, 200) != "let a" || !strings.HasPrefix(got.Header.Get("Content-Type"), "text/javascript") {
		t.Fatal(got.Header)
	}
	for _, uri := range []string{"/portal.html", "/index.html", "/secret.txt", "/assets/", "/assets", "/assets/x.js", "/api/hosts", "/api/members", "/api/setup", "/api/", "/verify", "/hosts"} {
		b.status(get(uri), 404)
	}
}

// TestInvite : ouvrir le lien ne le consomme pas ; s'en servir, si.
func TestInvite(t *testing.T) {
	b := newBench(t)
	bob := store.Member{Name: "bob", DisplayName: "Bob", Enabled: true}
	bob.Normalize()
	b.write(func(tx *sql.Tx) error { return store.CreateMember(tx, &bob) })
	token := b.invite(bob.ID)
	w := b.browser()
	for range 3 {
		if body := b.status(w.post("/api/invite", `{"token":"`+token+`"}`), 200); !strings.Contains(body, `"name":"bob"`) {
			t.Fatal(body)
		}
	}
	accept := func(token, password string) *http.Response {
		return w.post("/api/invite/password", `{"token":"`+token+`","password":"`+password+`"}`)
	}
	b.refused(accept(token, "court"), 422, "weak_password")
	b.refused(accept("faux", password), 404, "invite_invalid")
	b.status(accept(token, "le secret de bob !"), 200)
	if a := w.account(); a.Name != "bob" || !a.HasPassword || !a.Recent {
		t.Fatal(a)
	}
	b.refused(accept(token, password), 404, "invite_invalid")
	b.refused(w.post("/api/invite", `{"token":"`+token+`"}`), 404, "invite_invalid")
	b.status(b.browser().login("bob", "le secret de bob !"), 200)

	old := b.invite(bob.ID)
	b.now = b.now.Add(73 * time.Hour)
	b.refused(accept(old, password), 404, "invite_invalid")
	b.refused(w.send(RolePortal, "POST", portalName, "/api/invite/password", `{}`, "Origin", "https://a.fr"), 403, "bad_origin")
}

// TestInviteClosesSessions : un nouveau mot de passe ferme ce qui était ouvert.
func TestInviteClosesSessions(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	thief := b.open("alice", "a.fr")
	w := b.browser()
	b.status(w.post("/api/invite/password", `{"token":"`+b.invite(1)+`","password":"un nouveau secret"}`), 200)
	b.status(thief.page("a.fr", "/"), 302)
	b.status(b.browser().login("alice", password), 401)
}

// TestAccountPassword : changer de mot de passe exige une connexion récente et
// ferme les autres sessions, pas celle-ci.
func TestAccountPassword(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	other, w := b.open("alice", "a.fr"), b.open("alice", "a.fr")
	change := func(password string) *http.Response {
		return w.post("/api/account/password", `{"password":"`+password+`"}`)
	}
	b.refused(change("court"), 422, "weak_password")
	b.now = b.now.Add(11 * time.Minute)
	if w.account().Recent {
		t.Fatal("connexion encore récente")
	}
	b.refused(change("un nouveau secret"), 403, "needs_recent")
	b.status(w.login("alice", password), 200)
	b.status(w.follow(w.page("a.fr", "/")), 200)
	b.status(change("un nouveau secret"), 200)
	b.status(w.page("a.fr", "/"), 200)
	b.status(other.page("a.fr", "/"), 302)
	b.status(b.browser().login("alice", password), 401)
	b.refused(b.browser().post("/api/account/password", `{"password":"un nouveau secret"}`), 401, "unauthorized")
}

// TestAccountLDAP : le mot de passe d'un membre de l'annuaire ne se change pas ici.
func TestAccountLDAP(t *testing.T) {
	b := newBench(t)
	w := b.browser()
	b.status(w.login("alice", password), 200)
	b.write(func(tx *sql.Tx) error { _, err := tx.Exec("UPDATE members SET source='ldap'"); return err })
	b.refused(w.post("/api/account/password", `{"password":"un nouveau secret"}`), 409, "ldap_member")
}

// TestAccountSessions : chacun voit ses sessions et ferme les autres.
func TestAccountSessions(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	b.member("bob")
	bob := b.open("bob", "a.fr")
	other, w := b.open("alice", "a.fr"), b.open("alice", "a.fr")
	list := w.account().Sessions
	if len(list) != 2 || list[0].Current == list[1].Current {
		t.Fatal(list)
	}
	b.status(w.post("/api/account/sessions/close", ""), 200)
	if list = w.account().Sessions; len(list) != 1 || !list[0].Current {
		t.Fatal(list)
	}
	b.status(other.page("a.fr", "/"), 302)
	b.status(w.page("a.fr", "/"), 200)
	b.status(bob.page("a.fr", "/"), 200)
}
