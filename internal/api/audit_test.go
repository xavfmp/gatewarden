package api

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/store"
)

// Défauts trouvés par l'audit de sécurité de la 0.9.2.

// TestForeignCookie : un cookie du même nom, posé par un domaine voisin, ne déconnecte pas.
func TestForeignCookie(t *testing.T) {
	c, _, s, _ := signedIn(t)
	ask := func(method, path string) int {
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = c.remote
		r.Header.Set("Cookie", cookieName+"=faux; "+cookieName+"="+c.cookie.Value)
		r.Header.Set("X-CSRF-Token", c.csrf)
		w := httptest.NewRecorder()
		c.h.ServeHTTP(w, r)
		return w.Code
	}
	if code := ask("GET", "/api/me"); code != 200 {
		t.Error(code)
	}
	// La déconnexion ferme la vraie session.
	if code := ask("POST", "/api/logout"); code != 200 {
		t.Error(code)
	}
	c.expect(t, "GET", "/api/me", "", 401, "unauthorized")
	_ = s
}

// behind envoie une connexion relayée, venue de remote, pour le visiteur forwarded.
func behind(h http.Handler, remote, forwarded, password string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/api/login", strings.NewReader(strings.Replace(loginBody, "un mot de passe long", password, 1)))
	r.RemoteAddr = remote
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Forwarded-For", forwarded)
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// TestBehindOwnProxy : derrière le Caddy de Gatewarden, chaque visiteur a sa limite d'essais ;
// venu d'ailleurs, X-Forwarded-For ne donne pas d'essais de plus. Le cookie est Secure.
func TestBehindOwnProxy(t *testing.T) {
	_, _, s, now := signedIn(t)
	proxied := func(allow bool) http.Handler {
		return NewRouter(s, RouterConfig{AllowProxied: allow, Now: func() time.Time { return *now }})
	}
	h := proxied(true)
	for range 6 {
		behind(h, "127.0.0.1:1", "203.0.113.1", "faux")
	}
	if w := behind(h, "127.0.0.1:1", "203.0.113.1", "un mot de passe long"); w.Code != 429 {
		t.Error("limite sans effet :", w.Code)
	}
	w := behind(h, "127.0.0.1:1", "203.0.113.2", "un mot de passe long")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Set-Cookie"), "Secure") {
		t.Error(w.Code, w.Header())
	}
	if entries, err := s.store.ListAudit(t.Context(), 1); err != nil || entries[0].Detail != "203.0.113.2" {
		t.Error("adresse du journal :", entries, err)
	}
	for i := range 5 {
		behind(h, "172.18.0.9:1", "198.51.100."+string(rune('1'+i)), "faux")
	}
	if w := behind(h, "172.18.0.9:1", "198.51.100.9", "un mot de passe long"); w.Code != 429 {
		t.Error("en-tête d'un voisin cru :", w.Code)
	}
	if w := behind(proxied(false), "127.0.0.1:1", "203.0.113.3", "un mot de passe long"); w.Code != 403 {
		t.Error(w.Code)
	}
}

// TestBehindOwnProxyIPv6 : changer d'adresse dans son réseau IPv6 ne donne pas d'essais de plus.
func TestBehindOwnProxyIPv6(t *testing.T) {
	_, _, s, now := signedIn(t)
	h := NewRouter(s, RouterConfig{AllowProxied: true, Now: func() time.Time { return *now }})
	for i := range 5 {
		behind(h, "127.0.0.1:1", "2001:db8::"+strconv.Itoa(i+1), "faux")
	}
	if w := behind(h, "127.0.0.1:1", "2001:db8::99", "un mot de passe long"); w.Code != 429 {
		t.Error("limite contournée :", w.Code)
	}
	if w := behind(h, "127.0.0.1:1", "2001:db8:0:1::1", "un mot de passe long"); w.Code != 200 {
		t.Error("autre réseau :", w.Code)
	}
}

// TestStolenSessionDoesNotBlock : les essais ratés d'une session volée ne bloquent pas le
// propriétaire dans la sienne.
func TestStolenSessionDoesNotBlock(t *testing.T) {
	c, _, _, _ := signedIn(t)
	thief := *c
	c.expect(t, "POST", "/api/login", loginBody, 200, "")
	const change = `{"current":"%","new":"un autre mot de passe long"}`
	for range 5 {
		thief.expect(t, "POST", "/api/me/password", strings.Replace(change, "%", "faux", 1), 401, "invalid_credentials")
	}
	thief.expect(t, "POST", "/api/me/password", strings.Replace(change, "%", "un mot de passe long", 1), 429, "throttled")
	c.expect(t, "POST", "/api/me/password", strings.Replace(change, "%", "un mot de passe long", 1), 200, "")
}

// TestSessionNotThrottledByStrangers : des essais de connexion n'empêchent pas un
// administrateur connecté de confirmer une action.
func TestSessionNotThrottledByStrangers(t *testing.T) {
	c, _, _, _ := signedIn(t)
	stranger := &client{h: c.h, remote: c.remote}
	for range 6 {
		stranger.do(t, "POST", "/api/login", strings.Replace(loginBody, "long", "faux", 1))
	}
	stranger.expect(t, "POST", "/api/login", loginBody, 429, "throttled")
	const change = `{"current":"%","new":"un autre mot de passe long"}`
	for range 5 {
		c.expect(t, "POST", "/api/me/password", strings.Replace(change, "%", "faux", 1), 401, "invalid_credentials")
	}
	c.expect(t, "POST", "/api/me/password", strings.Replace(change, "%", "un mot de passe long", 1), 429, "throttled")
}

// TestPortalRenameSignsOut : quand le portail perd un nom, ses sessions sont fermées ; un
// autre changement les garde.
func TestPortalRenameSignsOut(t *testing.T) {
	c, _, s, now := signedIn(t)
	created := c.expect(t, "POST", "/api/hosts", portalBody, 201, "")
	path := "/api/hosts/" + jsonNumber(created["id"])
	member := store.Member{Name: "alice", Enabled: true}
	member.Normalize()
	open := func() {
		err := s.store.Tx(t.Context(), func(tx *sql.Tx) error {
			if member.ID == 0 {
				if err := store.CreateMember(tx, &member); err != nil {
					return err
				}
			}
			_, err := store.CreateMemberSession(tx, store.MemberSession{TokenHash: time.Now().String(), MemberID: member.ID,
				CreatedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sessions := func() (n int) {
		err := s.store.Tx(t.Context(), func(tx *sql.Tx) error { return tx.QueryRow("SELECT count(*) FROM member_sessions").Scan(&n) })
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	change := func(old, new string) {
		t.Helper()
		body := strings.Replace(portalBody, old, new, 1)
		out := c.expect(t, "GET", path, "", 200, "")
		c.expect(t, "PUT", path, strings.Replace(body, "{", `{"version":`+jsonNumber(out["version"])+`,`, 1), 200, "")
	}
	open()
	change(`["auth.a.fr"]`, `["auth.a.fr"]`)
	if sessions() != 1 {
		t.Error("déconnecté sans raison")
	}
	change(`["auth.a.fr"]`, `["b.fr"]`)
	if sessions() != 0 {
		t.Error("sessions gardées")
	}
	open()
	out := c.expect(t, "GET", path, "", 200, "")
	c.expect(t, "DELETE", path+"?version="+jsonNumber(out["version"]), "", 200, "")
	if sessions() != 0 {
		t.Error("sessions gardées après suppression")
	}
}

// jsonNumber écrit un entier lu dans une réponse JSON.
func jsonNumber(v any) string { return strconv.Itoa(int(v.(float64))) }
