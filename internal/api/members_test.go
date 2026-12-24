package api

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

// withPortal renvoie un client connecté, sur une installation qui a un portail.
func withPortal(t *testing.T) (*client, *Service, *time.Time) {
	t.Helper()
	c, _, s, now := signedIn(t)
	c.expect(t, "POST", "/api/hosts", portalBody, 201, "")
	return c, s, now
}

// TestMembersCRUD : créer, modifier, supprimer un membre ; chaque geste est
// journalisé.
func TestMembersCRUD(t *testing.T) {
	c, _, _, _ := signedIn(t)
	out := c.expect(t, "POST", "/api/members", `{"name":" Alice ","email":"alice@a.fr","groups":["famille"]}`, 201, "")
	if out["id"] != float64(1) || out["name"] != "alice" || out["enabled"] != true || out["source"] != "local" {
		t.Fatal(out)
	}
	c.expect(t, "POST", "/api/members", `{"name":"alice"}`, 409, "name_taken")
	if out := c.expect(t, "POST", "/api/members", `{"name":"a b"}`, 422, "validation"); code(out) != "name:invalid_name" {
		t.Fatal(out)
	}
	c.expect(t, "PUT", "/api/members/1", `{"name":"alice","groups":["amis"],"enabled":false,"version":1}`, 200, "")
	c.expect(t, "PUT", "/api/members/1", `{"name":"alice","enabled":true,"version":1}`, 409, "stale")
	c.expect(t, "PUT", "/api/members/9", `{"name":"x","version":1}`, 404, "not_found")
	c.expect(t, "DELETE", "/api/members/1?version=1", "", 409, "stale")
	c.expect(t, "DELETE", "/api/members/1?version=2", "", 200, "")
	if got := strings.TrimSpace(c.list(t, "/api/members")); got != "[]" {
		t.Fatal(got)
	}
	got := c.list(t, "/api/audit")
	for _, want := range []string{"member.create", "member.update", "member.delete", "[famille] → [amis]", "enabled: true → false"} {
		if !strings.Contains(got, want) {
			t.Errorf("%s absent : %s", want, got)
		}
	}
}

// TestMemberInvite : le lien n'est montré qu'une fois, le précédent ne vaut plus,
// et rien n'en reste dans le journal.
func TestMemberInvite(t *testing.T) {
	c, _, s, clock := signedIn(t)
	c.expect(t, "POST", "/api/members", `{"name":"alice"}`, 201, "")
	c.expect(t, "POST", "/api/members/1/invite", "", 409, "needs_portal")
	c.expect(t, "POST", "/api/hosts", portalBody, 201, "")
	link := func() string {
		out := c.expect(t, "POST", "/api/members/1/invite", "", 200, "")
		token, ok := strings.CutPrefix(out["url"].(string), "https://auth.a.fr/#invite=")
		if !ok || len(token) < 40 {
			t.Fatal(out)
		}
		return token
	}
	first, second := link(), link()
	now := *clock
	if _, err := s.store.InvitedMember(t.Context(), auth.HashToken(first), now); err != store.ErrNotFound {
		t.Fatal("ancien lien encore valable", err)
	}
	if m, err := s.store.InvitedMember(t.Context(), auth.HashToken(second), now); err != nil || m.Name != "alice" {
		t.Fatal(m, err)
	}
	if _, err := s.store.InvitedMember(t.Context(), auth.HashToken(second), now.Add(73*time.Hour)); err != store.ErrNotFound {
		t.Fatal("lien sans échéance", err)
	}
	if got := c.list(t, "/api/audit"); strings.Contains(got, second) || !strings.Contains(got, "member.invite") {
		t.Fatal(got)
	}
	c.expect(t, "PUT", "/api/members/1", `{"name":"alice","enabled":false,"version":1}`, 200, "")
	c.expect(t, "POST", "/api/members/1/invite", "", 409, "member_disabled")
	if _, err := s.store.InvitedMember(t.Context(), auth.HashToken(second), now); err != store.ErrNotFound {
		t.Fatal("lien d'un membre désactivé", err)
	}
	c.expect(t, "POST", "/api/members/9/invite", "", 404, "not_found")
}

// TestMemberSessionsAndPasskeys : l'administrateur ferme les sessions et retire
// une passkey perdue, ce qui déconnecte aussi le membre.
func TestMemberSessionsAndPasskeys(t *testing.T) {
	c, s, _ := withPortal(t)
	c.expect(t, "POST", "/api/members", `{"name":"alice"}`, 201, "")
	open := func(token string) {
		err := s.store.Tx(t.Context(), func(tx *sql.Tx) error {
			_, err := store.CreateMemberSession(tx, store.MemberSession{TokenHash: token, MemberID: 1, CreatedAt: 1000, ExpiresAt: 2000})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	closed := func(token string) bool {
		_, _, err := s.store.PortalSession(t.Context(), token, time.Unix(1500, 0))
		return err == store.ErrNotFound
	}
	open("a")
	c.expect(t, "POST", "/api/members/1/logout", "", 200, "")
	if !closed("a") {
		t.Fatal("session ouverte après logout")
	}
	err := s.store.Tx(t.Context(), func(tx *sql.Tx) error {
		return store.AddPasskey(tx, store.Passkey{MemberID: 1, CredentialID: "cle", RPID: "auth.a.fr", Name: "Téléphone", Data: "{}", CreatedAt: 1000})
	})
	if err != nil {
		t.Fatal(err)
	}
	open("b")
	if got := c.list(t, "/api/members"); !strings.Contains(got, `"passkeys":1`) {
		t.Fatal(got)
	}
	if got := c.list(t, "/api/members/1/passkeys"); !strings.Contains(got, "Téléphone") || strings.Contains(got, "{}") {
		t.Fatal(got)
	}
	c.expect(t, "DELETE", "/api/members/2/passkeys/1", "", 404, "not_found")
	c.expect(t, "DELETE", "/api/members/1/passkeys/1", "", 200, "")
	if !closed("b") {
		t.Fatal("session ouverte sans sa passkey")
	}
}

// TestPortalSettings : des durées bornées et cohérentes.
func TestPortalSettings(t *testing.T) {
	c, _, _, _ := signedIn(t)
	out := c.expect(t, "GET", "/api/portal/settings", "", 200, "")
	if out["idle"] != float64(86400) || out["lifetime"] != float64(604800) || out["remember"] != float64(2592000) {
		t.Fatal(out)
	}
	put := func(idle, lifetime, remember, version, status int, want string) {
		t.Helper()
		out := c.expect(t, "PUT", "/api/portal/settings", fmt.Sprintf(`{"idle":%d,"lifetime":%d,"remember":%d,"version":%d}`, idle, lifetime, remember, version), status, "")
		if status == 422 && code(out) != want {
			t.Fatal(out)
		}
	}
	put(60, 604800, 2592000, 1, 422, "idle:invalid_duration")
	put(3600, 1800, 2592000, 1, 422, "lifetime:invalid_duration")
	put(3600, 86400, 3600, 1, 422, "remember:invalid_duration")
	put(3600, 86400, 400*86400, 1, 422, "remember:invalid_duration")
	put(3600, 86400, 86400, 1, 200, "")
	put(3600, 86400, 86400, 1, 409, "")
}

// TestMembersRequireAdmin : un visiteur n'y a pas accès.
func TestMembersRequireAdmin(t *testing.T) {
	c, _, _, _ := signedIn(t)
	anonymous := &client{h: c.h, remote: c.remote}
	for _, r := range [][2]string{{"GET", "/api/members"}, {"POST", "/api/members"}, {"PUT", "/api/members/1"}, {"DELETE", "/api/members/1"},
		{"POST", "/api/members/1/invite"}, {"POST", "/api/members/1/logout"}, {"GET", "/api/members/1/passkeys"}, {"DELETE", "/api/members/1/passkeys/1"},
		{"GET", "/api/directory"}, {"PUT", "/api/directory"}, {"POST", "/api/directory/test"}, {"GET", "/api/portal/settings"}, {"PUT", "/api/portal/settings"}} {
		anonymous.expect(t, r[0], r[1], "{}", 401, "unauthorized")
	}
}
