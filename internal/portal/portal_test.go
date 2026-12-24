package portal

import (
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

const (
	portalName = "auth.a.fr"
	password   = "correct horse battery"
)

// passwordHash évite de refaire un calcul lent à chaque membre.
var passwordHash = auth.HashPassword(password)

// bench est un portail sur une base neuve, avec son horloge.
type bench struct {
	t     *testing.T
	p     *Portal
	db    *store.Store
	now   time.Time
	sites map[string]int64 // hôte de chaque nom
}

// newBench crée le portail et un membre alice, du groupe famille.
func newBench(t *testing.T) *bench {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	b := &bench{t: t, db: db, now: time.Unix(1_800_000_000, 0), sites: map[string]int64{}}
	b.p = New(db, Config{Now: func() time.Time { return b.now }})
	b.host(portalName, func(h *host.Host) { h.Kind = host.KindPortal })
	b.member("alice", "famille")
	return b
}

// write exécute fn dans une transaction.
func (b *bench) write(fn func(*sql.Tx) error) {
	b.t.Helper()
	if err := b.db.Tx(b.t.Context(), fn); err != nil {
		b.t.Fatal(err)
	}
}

// host ajoute un hôte réservé aux membres, modifié par change.
func (b *bench) host(name string, change func(*host.Host)) host.Host {
	b.t.Helper()
	h := host.Host{Kind: host.KindProxy, Domains: []string{name}, Scheme: "http", TargetHost: "app", TargetPort: 80,
		TLS: host.TLSInternal, ForceHTTPS: true, Enabled: true}
	h.Access = host.AccessMembers
	if change != nil {
		change(&h)
	}
	h.Normalize()
	if errs := h.Validate(); errs != nil {
		b.t.Fatal(name, errs)
	}
	b.write(func(tx *sql.Tx) error { return store.CreateHost(tx, &h) })
	for _, d := range h.Domains {
		b.sites[d] = h.ID
	}
	return h
}

// member ajoute un membre dont le mot de passe est password.
func (b *bench) member(name string, groups ...string) store.Member {
	b.t.Helper()
	m := store.Member{Name: name, Groups: groups, Enabled: true, Email: name + "@a.fr"}
	m.Normalize()
	b.write(func(tx *sql.Tx) error {
		if err := store.CreateMember(tx, &m); err != nil {
			return err
		}
		return store.SetMemberPassword(tx, m.ID, passwordHash)
	})
	return m
}

// browser garde les cookies de chaque nom, comme un navigateur.
type browser struct {
	b   *bench
	jar map[string]map[string]string
	ip  string
	// noCookies simule un navigateur qui les refuse.
	noCookies bool
}

// browser ouvre un navigateur vierge.
func (b *bench) browser() *browser {
	return &browser{b: b, jar: map[string]map[string]string{}, ip: "203.0.113.7"}
}

// send joue le rôle de Caddy : il présente la requête au portail avec les
// en-têtes de confiance.
func (w *browser) send(role, method, name, uri, body string, headers ...string) *http.Response {
	w.b.t.Helper()
	target := uri
	if role == RoleVerify {
		target = "/verify"
	}
	r := httptest.NewRequest("GET", "/", strings.NewReader(body))
	u, err := url.ParseRequestURI(target)
	if err != nil {
		w.b.t.Fatal(err)
	}
	r.URL, r.RequestURI, r.Method, r.Host = u, target, method, name
	if role == RoleVerify {
		r.Method = "GET"
	}
	r.Header.Set("X-Forwarded-For", w.ip)
	r.Header.Set(HeaderRole, role)
	r.Header.Set(HeaderHost, strconv.FormatInt(w.b.sites[name], 10))
	r.Header.Set("X-Forwarded-Host", name)
	r.Header.Set("X-Forwarded-Method", method)
	r.Header.Set("X-Forwarded-Uri", uri)
	for k, v := range w.jar[name] {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	w.b.p.ServeHTTP(rec, r)
	resp := rec.Result()
	for _, c := range resp.Cookies() {
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Domain != "" || c.Path != "/" || !strings.HasPrefix(c.Name, "__Host-") {
			w.b.t.Fatalf("cookie mal protégé : %+v", c)
		}
		if w.noCookies {
			continue
		}
		if w.jar[name] == nil {
			w.jar[name] = map[string]string{}
		}
		if c.MaxAge < 0 {
			delete(w.jar[name], c.Name)
		} else {
			w.jar[name][c.Name] = c.Value
		}
	}
	return resp
}

// page demande une page d'un site, comme en suivant un lien.
func (w *browser) page(name, uri string) *http.Response {
	return w.send(RoleVerify, "GET", name, uri, "", "Sec-Fetch-Mode", "navigate", "Accept", "text/html")
}

// login se connecte sur le portail.
func (w *browser) login(name, password string) *http.Response {
	return w.send(RolePortal, "POST", portalName, "/api/login", `{"name":"`+name+`","password":"`+password+`"}`, "Origin", "https://"+portalName)
}

// follow suit les redirections depuis la réponse resp, jusqu'à une réponse qui
// n'en est pas une.
func (w *browser) follow(resp *http.Response) *http.Response {
	w.b.t.Helper()
	for range 10 {
		if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
			return resp
		}
		u, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || u.Scheme != "https" {
			w.b.t.Fatal(resp.Header.Get("Location"), err)
		}
		switch {
		case u.Host == portalName:
			resp = w.send(RolePortal, "GET", portalName, u.RequestURI(), "")
		case strings.HasPrefix(u.Path, host.PortalPath):
			resp = w.send(RoleSite, "GET", u.Host, u.RequestURI(), "")
		default:
			resp = w.page(u.Host, u.RequestURI())
		}
	}
	w.b.t.Fatal("boucle de redirections")
	return nil
}

// status vérifie le code de resp et renvoie son corps.
func (b *bench) status(resp *http.Response, want int) string {
	b.t.Helper()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		b.t.Fatalf("%d au lieu de %d : %s %s", resp.StatusCode, want, body, resp.Header.Get("Location"))
	}
	return string(body)
}

// open connecte name et ouvre le site ; elle échoue si l'accès est refusé.
func (b *bench) open(name, site string) *browser {
	b.t.Helper()
	w := b.browser()
	b.status(w.login(name, password), 200)
	b.status(w.follow(w.page(site, "/")), 200)
	return w
}

// TestRoles : sans le rôle donné par Caddy, ou avec un chemin réservé inexact,
// rien n'est servi.
func TestRoles(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", nil)
	w := b.browser()
	b.status(w.send("", "GET", "a.fr", "/", ""), 404)
	b.status(w.send(RolePortal, "GET", portalName, "/verify", ""), 404)
	for _, uri := range []string{"/.GATEWARDEN/auth", "//.gatewarden/auth", "/.gatewarden/", "/.gatewarden/auth/", "/.gatewarden/../api/me", "/.gatewarden/x"} {
		b.status(w.send(RoleSite, "GET", "a.fr", uri, ""), 404)
	}
}
