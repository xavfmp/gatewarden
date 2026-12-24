package api

import (
	"database/sql"
	"net"
	"strings"
	"testing"

	"gatewarden/internal/store"
)

// ldapBody est un annuaire complet ; extra complète le JSON.
func ldapBody(extra string) string {
	return `{"enabled":true,"url":"ldap://ldap.a.fr:389/","bindDn":"cn=lecture,dc=a,dc=fr","base":"dc=a,dc=fr","filter":"(uid=%s)",
		"attrId":"entryUUID","attrName":"uid"` + extra + `}`
}

// TestDirectorySettings : le mot de passe ne ressort jamais, et ne suit pas un
// changement d'adresse.
func TestDirectorySettings(t *testing.T) {
	c, _, s, _ := signedIn(t)
	if out := c.expect(t, "GET", "/api/directory", "", 200, ""); out["enabled"] != false || out["hasPassword"] != false {
		t.Fatal(out)
	}
	if out := c.expect(t, "PUT", "/api/directory", ldapBody(`,"version":1`), 422, "validation"); code(out) != "password:required" {
		t.Fatal(out)
	}
	const secret = "mot de passe LDAP secret"
	out := c.expect(t, "PUT", "/api/directory", ldapBody(`,"version":1,"password":"`+secret+`"`), 200, "")
	if out["hasPassword"] != true || out["url"] != "ldap://ldap.a.fr:389" || out["version"] != float64(2) {
		t.Fatal(out)
	}
	c.expect(t, "PUT", "/api/directory", ldapBody(`,"version":1`), 409, "stale")
	c.expect(t, "PUT", "/api/directory", ldapBody(`,"version":2`), 200, "")
	if d, _ := s.store.Directory(t.Context()); d.Password != secret {
		t.Fatal("mot de passe perdu")
	}
	moved := strings.Replace(ldapBody(`,"version":3`), "ldap.a.fr", "evil.fr", 1)
	if out := c.expect(t, "PUT", "/api/directory", moved, 422, "validation"); code(out) != "password:required" {
		t.Fatal(out)
	}
	moved = strings.Replace(ldapBody(`,"name":"x"`), "ldap.a.fr", "evil.fr", 1)
	if out := c.expect(t, "POST", "/api/directory/test", moved, 422, "validation"); code(out) != "password:required" {
		t.Fatal(out)
	}
	for _, path := range []string{"/api/audit", "/api/directory"} {
		if got := c.list(t, path); strings.Contains(got, secret) || !strings.Contains(got, "ldap.a.fr") {
			t.Fatal(got)
		}
	}
	if got := s.Secrets.Redact("x " + secret); strings.Contains(got, secret) {
		t.Fatal("mot de passe non masqué des journaux")
	}
}

// TestDirectoryTest : un essai dit ce qui ne va pas.
func TestDirectoryTest(t *testing.T) {
	c, _, _, _ := signedIn(t)
	if out := c.expect(t, "POST", "/api/directory/test", ldapBody(`,"password":"x"`), 422, "validation"); code(out) != "name:required" {
		t.Fatal(out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()
	body := strings.Replace(ldapBody(`,"password":"x","name":"alice"`), "ldap.a.fr:389", address, 1)
	if out := c.expect(t, "POST", "/api/directory/test", body, 422, "directory_unreachable"); out["detail"] == "" {
		t.Fatal(out)
	}
}

// TestLDAPMember : l'administrateur suspend un membre de l'annuaire, sans pouvoir
// changer ce qui vient de l'annuaire ni l'inviter.
func TestLDAPMember(t *testing.T) {
	c, s, now := withPortal(t)
	err := s.store.Tx(t.Context(), func(tx *sql.Tx) error {
		_, err := store.SaveDirectoryMember(t.Context(), tx, store.Member{Name: "carol", ExternalID: "id", Groups: []string{"famille"}}, *now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	c.expect(t, "POST", "/api/members/1/invite", "", 409, "ldap_member")
	out := c.expect(t, "PUT", "/api/members/1", `{"name":"autre","groups":["admins"],"enabled":false,"version":1}`, 200, "")
	if out["name"] != "carol" || out["enabled"] != false || out["source"] != "ldap" || len(out["groups"].([]any)) != 1 {
		t.Fatal(out)
	}
}
