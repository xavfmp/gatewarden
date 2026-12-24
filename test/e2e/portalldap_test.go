// Après portal_test.go dans l'ordre des fichiers : la page de connexion doit exister.

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

const (
	siteC    = "https://ldap.site-c.test"
	ldapBase = "dc=e2e,dc=test"
	ldapPass = "mot-de-passe-lldap-e2e" // compte jetable du banc
)

// lldap appelle l'API de LLDAP.
type lldap struct{ token string }

// post envoie body à path et décode la réponse dans out.
func (l *lldap) post(path string, body, out any) error {
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", "http://lldap:17170"+path, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+l.token)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("lldap %s : %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// query exécute une requête GraphQL.
func (l *lldap) query(t *testing.T, query string) map[string]any {
	t.Helper()
	var out struct {
		Data   map[string]any
		Errors []any
	}
	if err := l.post("/api/graphql", map[string]string{"query": query}, &out); err != nil || len(out.Errors) > 0 {
		t.Fatal(query, err, out.Errors)
	}
	return out.Data
}

// newDirectory remplit LLDAP : dora, du groupe collegues.
func newDirectory(t *testing.T) (*lldap, int) {
	t.Helper()
	l := &lldap{}
	eventually(t, 30*time.Second, func() error {
		var out struct{ Token string }
		err := l.post("/auth/simple/login", map[string]string{"username": "admin", "password": ldapPass}, &out)
		l.token = out.Token
		return err
	})
	l.query(t, `mutation{createUser(user:{id:"dora",email:"dora@e2e.test",displayName:"Dora"}){id}}`)
	group := int(l.query(t, `mutation{createGroup(name:"collegues"){id}}`)["createGroup"].(map[string]any)["id"].(float64))
	l.query(t, fmt.Sprintf(`mutation{addUserToGroup(userId:"dora",groupId:%d){ok}}`, group))
	conn, err := ldap.DialURL("ldap://lldap:3890")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.Bind("uid=admin,ou=people,"+ldapBase, ldapPass); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.PasswordModify(ldap.NewPasswordModifyRequest("uid=dora,ou=people,"+ldapBase, "", password)); err != nil {
		t.Fatal(err)
	}
	return l, group
}

// TestLDAP : une personne de l'annuaire ouvre le site réservé à son groupe, puis
// plus quand elle le quitte.
func TestLDAP(t *testing.T) {
	if os.Getenv("E2E_PHASE") != "" {
		t.Skip("phase suivante")
	}
	s := login(t)
	l, group := newDirectory(t)
	settings := map[string]any{"enabled": true, "url": "ldap://lldap:3890", "bindDn": "uid=admin,ou=people," + ldapBase, "password": ldapPass, "base": ldapBase,
		"filter": "(&(objectClass=person)(|(uid=%s)(mail=%s)))", "attrId": "entryUUID", "attrName": "uid", "attrDisplay": "cn", "attrMail": "mail", "attrGroups": "memberOf", "version": 1}
	if code, out := s.call(t, "PUT", "/api/directory", settings); code != 200 {
		t.Fatal(code, out)
	}
	settings["name"] = "dora@e2e.test"
	if code, out := s.call(t, "POST", "/api/directory/test", settings); code != 200 || out["name"] != "dora" || fmt.Sprint(out["groups"]) != "[collegues]" {
		t.Fatal(code, out)
	}
	h := hostFor("ldap.site-c.test", "internal", 8080)
	h["forceHttps"], h["access"], h["accessGroups"] = true, "selected", []string{"collegues"}
	s.create(t, h)

	enter := func(name, password string) (*visitor, int) {
		v := newVisitor(t, false)
		return v, v.post(t, "/api/login", map[string]string{"name": name, "password": password})
	}
	if _, code := enter("dora", "faux"); code != 401 {
		t.Fatal(code)
	}
	v, code := enter("dora@e2e.test", password)
	if code != 200 {
		t.Fatal(code)
	}
	v.lands(t, siteC+"/", 200, siteC+"/")

	l.query(t, fmt.Sprintf(`mutation{removeUserFromGroup(userId:"dora",groupId:%d){ok}}`, group))
	if v, code = enter("dora", password); code != 200 {
		t.Fatal(code)
	}
	v.lands(t, siteC+"/", 403, portalURL+"/go")
}

// TestLDAPDown : annuaire arrêté, un membre local se connecte ; l'administration
// dit que l'annuaire ne répond pas.
func TestLDAPDown(t *testing.T) {
	if os.Getenv("E2E_PHASE") != "ldap-down" {
		t.Skip("lancé par run.sh après l'arrêt de l'annuaire")
	}
	s := login(t)
	if code, out := s.call(t, "PUT", "/api/members/1", map[string]any{"name": "alice", "groups": []string{"famille"}, "enabled": true, "version": 2}); code != 200 {
		t.Fatal(code, out)
	}
	v := newVisitor(t, false)
	eventually(t, 15*time.Second, func() error { _, _, _, err := v.open(portalURL + "/"); return err })
	if code := v.post(t, "/api/login", map[string]string{"name": "dora", "password": password}); code != 401 {
		t.Fatal(code)
	}
	if code := v.post(t, "/api/login", map[string]string{"name": "alice", "password": password}); code != 200 {
		t.Fatal(code)
	}
	v.lands(t, siteB+"/", 200, siteB+"/")
	if _, out := s.call(t, "GET", "/api/directory", nil); out["status"].(map[string]any)["code"] != "directory_unreachable" {
		t.Fatal(out)
	}
}
