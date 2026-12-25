package api

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

// secondBody crée le deuxième administrateur des tests.
const secondBody = `{"email":" Bob@Exemple.FR ","password":"le secret de bob !","current":"un mot de passe long"}`

// confirmBody redonne le mot de passe du compte initial.
const confirmBody = `{"password":"un mot de passe long"}`

// bob renvoie un client connecté avec le deuxième compte, créé par c.
func bob(t *testing.T, c *client) *client {
	t.Helper()
	c.expect(t, "POST", "/api/users", secondBody, 201, "")
	b := &client{h: c.h, remote: c.remote}
	b.expect(t, "POST", "/api/login", `{"email":"bob@exemple.fr","password":"le secret de bob !"}`, 200, "")
	return b
}

// TestUsersCRUD : créer, lister, supprimer ; chaque geste est journalisé.
func TestUsersCRUD(t *testing.T) {
	c, _, _, _ := signedIn(t)
	out := c.expect(t, "POST", "/api/users", secondBody, 201, "")
	if out["email"] != "bob@exemple.fr" || out["id"] != float64(2) {
		t.Fatal(out)
	}
	c.expect(t, "POST", "/api/users", secondBody, 409, "email_taken")
	c.expect(t, "POST", "/api/users", `{"email":"x","password":"le secret de bob !"}`, 422, "invalid_email")
	c.expect(t, "POST", "/api/users", `{"email":"x@y.fr","password":"court"}`, 422, "weak_password")
	want := `[{"id":1,"email":"admin@exemple.fr","secondFactor":false},{"id":2,"email":"bob@exemple.fr","secondFactor":false}]`
	if got := strings.TrimSpace(c.list(t, "/api/users")); got != want {
		t.Fatal(got)
	}
	c.expect(t, "DELETE", "/api/users/2", `{"password":"faux mot de passe"}`, 401, "invalid_credentials")
	c.expect(t, "POST", "/api/users", `{"email":"x@y.fr","password":"le secret de x !!"}`, 401, "invalid_credentials")
	c.expect(t, "DELETE", "/api/users/2", confirmBody, 200, "")
	c.expect(t, "DELETE", "/api/users/2", confirmBody, 404, "not_found")
	got := c.list(t, "/api/audit")
	for _, w := range []string{"user.create", "user.delete", "bob@exemple.fr"} {
		if !strings.Contains(got, w) {
			t.Errorf("%s absent : %s", w, got)
		}
	}
	if strings.Contains(got, "secret de bob") {
		t.Fatal("mot de passe journalisé")
	}
}

// TestCannotDeleteSelf : on ne se supprime pas ; il reste donc toujours un compte.
func TestCannotDeleteSelf(t *testing.T) {
	c, _, _, _ := signedIn(t)
	c.expect(t, "DELETE", "/api/users/1", confirmBody, 409, "self_delete")
}

// TestConcurrentMutualDelete : deux administrateurs se suppriment en même temps ;
// un seul y parvient.
func TestConcurrentMutualDelete(t *testing.T) {
	c, _, _, _ := signedIn(t)
	b := bob(t, c)
	codes := make([]int, 2)
	var wg sync.WaitGroup
	for i, who := range []*client{c, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i], _ = who.do(t, "DELETE", fmt.Sprintf("/api/users/%d", 2-i), []string{confirmBody, `{"password":"le secret de bob !"}`}[i])
		}()
	}
	wg.Wait()
	if (codes[0] == 200) == (codes[1] == 200) {
		t.Fatal(codes)
	}
	winner := c
	if codes[1] == 200 {
		winner = b
	}
	if got := winner.list(t, "/api/users"); strings.Count(got, `"id"`) != 1 {
		t.Fatal(got)
	}
}

// TestDeletedUserSessionDies : la suppression déconnecte aussitôt.
func TestDeletedUserSessionDies(t *testing.T) {
	c, _, _, _ := signedIn(t)
	b := bob(t, c)
	c.expect(t, "DELETE", "/api/users/2", confirmBody, 200, "")
	b.expect(t, "GET", "/api/me", "", 401, "unauthorized")
}

// TestUsersNeedAuth : rien sans session.
func TestUsersNeedAuth(t *testing.T) {
	c, _, _, _ := server(t)
	for _, r := range [][2]string{{"GET", "/api/users"}, {"POST", "/api/users"}, {"DELETE", "/api/users/1"}} {
		c.expect(t, r[0], r[1], "{}", 401, "unauthorized")
	}
}
