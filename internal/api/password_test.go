package api

import (
	"strings"
	"testing"
)

// newPassword est le mot de passe choisi dans les tests de changement.
const newPassword = "un tout autre secret"

// change demande le remplacement de current.
func change(current string) string {
	return `{"current":"` + current + `","new":"` + newPassword + `"}`
}

// TestChangePassword : l'ancien ne vaut plus, les autres sessions tombent, la
// session courante reste.
func TestChangePassword(t *testing.T) {
	c, _, _, _ := signedIn(t)
	other := &client{h: c.h, remote: c.remote}
	other.expect(t, "POST", "/api/login", loginBody, 200, "")
	c.expect(t, "POST", "/api/me/password", change("un mot de passe long"), 200, "")
	c.expect(t, "GET", "/api/me", "", 200, "")
	other.expect(t, "GET", "/api/me", "", 401, "unauthorized")
	other.expect(t, "POST", "/api/login", loginBody, 401, "invalid_credentials")
	other.expect(t, "POST", "/api/login", strings.Replace(loginBody, "un mot de passe long", newPassword, 1), 200, "")
	got := c.list(t, "/api/audit")
	if !strings.Contains(got, `"action":"user.password"`) || strings.Contains(got, newPassword) {
		t.Fatal(got)
	}
}

// TestChangePasswordRefused : mot de passe actuel faux, nouveau trop court, et
// essais limités comme à la connexion.
func TestChangePasswordRefused(t *testing.T) {
	c, _, _, _ := signedIn(t)
	c.expect(t, "POST", "/api/me/password", `{"current":"un mot de passe long","new":"court"}`, 422, "weak_password")
	for range 5 {
		c.expect(t, "POST", "/api/me/password", change("faux mot de passe"), 401, "invalid_credentials")
	}
	c.expect(t, "POST", "/api/me/password", change("un mot de passe long"), 429, "throttled")
}
