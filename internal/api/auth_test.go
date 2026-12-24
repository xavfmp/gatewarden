package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/settings"
)

// client joue le navigateur : il garde le cookie et le jeton CSRF.
type client struct {
	h      http.Handler
	cookie *http.Cookie
	csrf   string
	remote string
}

// server assemble un routeur de test ; now permet d'avancer l'horloge.
func server(t *testing.T) (*client, *fakeEngine, *Service, *time.Time) {
	t.Helper()
	s, f := newService(t)
	now := time.Unix(1_800_000_000, 0)
	h := NewRouter(s, RouterConfig{SetupToken: "jeton", Now: func() time.Time { return now },
		StreamPorts: settings.PortRange{First: 20000, Last: 20009}, AdminPort: 81})
	return &client{h: h, remote: "192.168.1.2:4000"}, f, s, &now
}

// do envoie une requête JSON et renvoie le statut et le corps décodé.
func (c *client) do(t *testing.T, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = c.remote
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	for _, k := range rec.Result().Cookies() {
		c.cookie = k
	}
	data, _ := io.ReadAll(rec.Body)
	var out map[string]any
	json.Unmarshal(data, &out)
	if out != nil {
		if s, ok := out["csrf"].(string); ok {
			c.csrf = s
		}
	}
	return rec.Code, out
}

// expect vérifie le statut et, s'il est donné, le code d'erreur.
func (c *client) expect(t *testing.T, method, path, body string, status int, code string) map[string]any {
	t.Helper()
	got, out := c.do(t, method, path, body)
	if got != status || (code != "" && out["error"] != code) {
		t.Fatalf("%s %s : %d %v, attendu %d %s", method, path, got, out, status, code)
	}
	return out
}

// Corps des requêtes d'initialisation et de connexion des tests.
const (
	setupBody = `{"token":"jeton","email":"Admin@Exemple.fr","password":"un mot de passe long"}`
	loginBody = `{"email":"admin@exemple.fr","password":"un mot de passe long"}`
)

// signedIn renvoie un client connecté au compte initial.
func signedIn(t *testing.T) (*client, *fakeEngine, *Service, *time.Time) {
	t.Helper()
	c, f, s, now := server(t)
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	c.expect(t, "POST", "/api/login", loginBody, 200, "")
	c.expect(t, "GET", "/api/me", "", 200, "")
	return c, f, s, now
}

// TestSetupOnce : l'initialisation n'a lieu qu'une fois.
func TestSetupOnce(t *testing.T) {
	c, _, _, _ := server(t)
	if out := c.expect(t, "GET", "/api/setup", "", 200, ""); out["needed"] != true {
		t.Fatal(out)
	}
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	c.expect(t, "POST", "/api/setup", setupBody, 409, "setup_done")
	if out := c.expect(t, "GET", "/api/setup", "", 200, ""); out["needed"] != false {
		t.Fatal(out)
	}
}

// TestSetupGuards : jeton, adresse, mot de passe, adresse électronique, type.
func TestSetupGuards(t *testing.T) {
	c, _, _, _ := server(t)
	c.expect(t, "POST", "/api/setup", strings.Replace(setupBody, "jeton", "faux", 1), 403, "bad_token")
	c.expect(t, "POST", "/api/setup", `{"token":"jeton","email":"a@b.fr","password":"court"}`, 422, "weak_password")
	c.expect(t, "POST", "/api/setup", `{"token":"jeton","email":"pas une adresse","password":"un mot de passe long"}`, 422, "invalid_email")
	c.remote = "8.8.8.8:1000"
	c.expect(t, "POST", "/api/setup", setupBody, 403, "not_local")
	c.remote = "127.0.0.1:1000"
	req := httptest.NewRequest("POST", "/api/setup", strings.NewReader(setupBody))
	req.RemoteAddr = c.remote
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatal(rec.Code)
	}
}

// TestLoginAndMe : connexion, identité, puis déconnexion.
func TestLoginAndMe(t *testing.T) {
	c, _, _, _ := signedIn(t)
	if out := c.expect(t, "GET", "/api/me", "", 200, ""); out["email"] != "admin@exemple.fr" || out["csrf"] == "" {
		t.Fatal(out)
	}
	if !c.cookie.HttpOnly || c.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie : %+v", c.cookie)
	}
	old := c.cookie
	c.expect(t, "POST", "/api/logout", "{}", 200, "")
	c.cookie = old
	c.expect(t, "GET", "/api/me", "", 401, "unauthorized")
}

// TestWrongPasswordSameMessageAsUnknownUser : rien ne révèle quels comptes existent.
func TestWrongPasswordSameMessageAsUnknownUser(t *testing.T) {
	c, _, _, _ := server(t)
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	c.expect(t, "POST", "/api/login", `{"email":"admin@exemple.fr","password":"mauvais mot de passe"}`, 401, "invalid_credentials")
	c.expect(t, "POST", "/api/login", `{"email":"x@exemple.fr","password":"mauvais mot de passe"}`, 401, "invalid_credentials")
}

// TestLoginThrottle : après cinq échecs, l'adresse attend, même avec le bon mot de passe.
func TestLoginThrottle(t *testing.T) {
	c, _, _, _ := server(t)
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	for range 5 {
		c.expect(t, "POST", "/api/login", `{"email":"x@b.fr","password":"mauvais mot de passe"}`, 401, "")
	}
	c.expect(t, "POST", "/api/login", loginBody, 429, "throttled")
}

// TestCSRFRequired : une écriture sans le jeton est refusée.
func TestCSRFRequired(t *testing.T) {
	c, _, _, _ := signedIn(t)
	c.csrf = ""
	c.expect(t, "POST", "/api/logout", "{}", 403, "csrf")
}

// TestExpiredSession : une session dure 12 heures.
func TestExpiredSession(t *testing.T) {
	c, _, _, now := signedIn(t)
	*now = now.Add(11 * time.Hour)
	c.expect(t, "GET", "/api/me", "", 200, "")
	*now = now.Add(2 * time.Hour)
	c.expect(t, "GET", "/api/me", "", 401, "unauthorized")
}
