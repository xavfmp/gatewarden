package api

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/store"
)

// alertBody est une saisie des alertes ; extra complète ou remplace des champs.
func alertBody(version int, extra string) string {
	b, _ := json.Marshal(version)
	return `{"lang":"fr","zone":"Europe/Paris","off":[],"ignoredHosts":[],"wafThreshold":100,"version":` + string(b) + extra + `}`
}

// TestAlertSettings : les secrets ne ressortent jamais, et ne servent que vers le même
// serveur.
func TestAlertSettings(t *testing.T) {
	var journal bytes.Buffer
	log.SetOutput(&journal)
	defer log.SetOutput(os.Stderr)
	c, _, s, _ := signedIn(t)
	out := c.expect(t, "GET", "/api/alerts/settings", "", 200, "")
	if out["hasPassword"] != false || out["wafThreshold"] != float64(100) || out["email"].(map[string]any)["enabled"] != false {
		t.Fatal(out)
	}
	const mail = `,"email":{"enabled":true,"host":"smtp.a.fr","port":465,"security":"tls","username":"u","from":"gw@a.fr","to":[" x@b.fr "]}`
	const push = `,"ntfy":{"enabled":true,"server":"https://ntfy.a.fr/","topic":"sujet-1"}`
	const calls = `,"webhook":{"enabled":true},"heartbeat":{"enabled":true}`
	if out := c.expect(t, "PUT", "/api/alerts/settings", alertBody(1, mail), 422, "validation"); code(out) != "email.password:required" {
		t.Fatal(out)
	}
	secrets := []string{"MotDePasseSMTP", "tk_JetonNtfy", "https://n8n.a.fr/hook/CheminSecret", "Bearer EnTeteSecret", "https://hc.a.fr/VieSecrete"}
	out = c.expect(t, "PUT", "/api/alerts/settings", alertBody(1, mail+push+calls+
		`,"password":"`+secrets[0]+`","token":"`+secrets[1]+`","webhookUrl":"`+secrets[2]+`","authorization":"`+secrets[3]+`","heartbeatUrl":"`+secrets[4]+`"`), 200, "")
	if out["version"] != float64(2) || out["hasPassword"] != true || out["hasToken"] != true || out["hasAuthorization"] != true ||
		out["webhookOrigin"] != "https://n8n.a.fr" || out["heartbeatOrigin"] != "https://hc.a.fr" || out["ntfy"].(map[string]any)["server"] != "https://ntfy.a.fr" {
		t.Fatal(out)
	}
	c.expect(t, "PUT", "/api/alerts/settings", alertBody(1, ""), 409, "stale")

	// Rien de saisi : tout est conservé.
	c.expect(t, "PUT", "/api/alerts/settings", alertBody(2, mail+push+calls), 200, "")
	get := func() store.AlertSecrets { a, _ := s.store.AlertSettings(t.Context()); return a.Secrets }
	if got := get(); got != (store.AlertSecrets{Password: secrets[0], Token: secrets[1], WebhookURL: secrets[2], Authorization: secrets[3], HeartbeatURL: secrets[4]}) {
		t.Fatal(got)
	}
	for _, path := range []string{"/api/alerts/settings", "/api/alerts", "/api/audit", "/api/status"} {
		got := c.list(t, path)
		for _, secret := range secrets {
			if strings.Contains(got, strings.TrimPrefix(secret, "Bearer ")) || strings.Contains(got, "CheminSecret") {
				t.Fatal(path, got)
			}
		}
	}
	if got := s.Secrets.Redact(strings.Join(secrets, " ")); strings.Contains(got, "Secret") || strings.Contains(got, "Passe") {
		t.Fatal("non masqué des journaux", got)
	}

	// Un autre serveur ne reçoit pas les secrets du premier.
	for _, change := range [][2]string{{"smtp.a.fr", "evil.fr"}, {`"tls"`, `"starttls"`}, {`"username":"u"`, `"username":"v"`}, {"465", "466"}} {
		moved := alertBody(3, strings.Replace(mail, change[0], change[1], 1))
		if out := c.expect(t, "PUT", "/api/alerts/settings", moved, 422, "validation"); code(out) != "email.password:required" {
			t.Fatal(out)
		}
		moved = strings.TrimSuffix(moved, "}") + `,"channel":"email"}`
		if out := c.expect(t, "POST", "/api/alerts/test", moved, 422, "validation"); code(out) != "email.password:required" {
			t.Fatal(out)
		}
	}
	c.expect(t, "PUT", "/api/alerts/settings", alertBody(3, strings.Replace(push, "ntfy.a.fr", "evil.fr", 1)+calls+`,"webhookUrl":"https://evil.fr/x"`), 200, "")
	if got := get(); got.Token != "" || got.Authorization != "" || got.WebhookURL != "https://evil.fr/x" {
		t.Fatal(got)
	}
	// L'en-tête suit le serveur, écrit autrement ou non, mais pas vers du HTTP en clair.
	c.expect(t, "PUT", "/api/alerts/settings", alertBody(4, calls+`,"authorization":"Bearer EnTeteSecret"`), 200, "")
	c.expect(t, "PUT", "/api/alerts/settings", alertBody(5, calls+`,"webhookUrl":"https://EVIL.fr:443/y"`), 200, "")
	if get().Authorization == "" {
		t.Fatal("en-tête perdu pour le même serveur")
	}
	c.expect(t, "PUT", "/api/alerts/settings", alertBody(6, calls+`,"webhookUrl":"http://evil.fr/y"`), 200, "")
	if get().Authorization != "" {
		t.Fatal("en-tête gardé en clair")
	}
	// Vide n'est pas absent : c'est un retrait.
	c.expect(t, "PUT", "/api/alerts/settings", alertBody(7, `,"heartbeatUrl":""`), 200, "")
	if get().HeartbeatURL != "" {
		t.Fatal("non retiré")
	}
	if strings.Contains(journal.String(), "Secret") {
		t.Fatal(journal.String())
	}
	if got := c.list(t, "/api/audit"); !strings.Contains(got, "alerts.settings") {
		t.Fatal(got)
	}
}

// TestAlertIgnoredHosts : seuls restent des sites qui existent.
func TestAlertIgnoredHosts(t *testing.T) {
	c, _, s, _ := signedIn(t)
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, "")
	c.expect(t, "PUT", "/api/alerts/settings", strings.Replace(alertBody(1, ""), `"ignoredHosts":[]`, `"ignoredHosts":[1,1,99]`, 1), 200, "")
	if a, _ := s.store.AlertSettings(t.Context()); len(a.IgnoredHosts) != 1 || a.IgnoredHosts[0] != 1 {
		t.Fatal(a.IgnoredHosts)
	}
}

// TestAlertTest : un essai part avec la saisie, sans rien enregistrer, et dit ce qui ne va
// pas.
func TestAlertTest(t *testing.T) {
	c, _, s, _ := signedIn(t)
	status, got := 200, ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = string(body)
		w.WriteHeader(status)
	}))
	defer server.Close()
	// Les autres canaux, à moitié remplis, ne gênent pas.
	body := alertBody(1, `,"channel":"webhook","webhookUrl":"`+server.URL+`/Chemin","email":{"enabled":true}`)
	c.expect(t, "POST", "/api/alerts/test", body, 200, "")
	if !strings.Contains(got, `"status":"test"`) || !strings.Contains(got, "Gatewarden : essai") {
		t.Fatal(got)
	}
	if a, _ := s.store.AlertSettings(t.Context()); a.Version != 1 || a.Secrets.WebhookURL != "" {
		t.Fatal(a)
	}
	status = 403
	if out := c.expect(t, "POST", "/api/alerts/test", body, 422, "alert_auth"); out["detail"] != "403" {
		t.Fatal(out)
	}
	server.Close()
	c.expect(t, "POST", "/api/alerts/test", body, 422, "alert_refused")
	c.expect(t, "POST", "/api/alerts/test", alertBody(1, `,"channel":"x"`), 400, "bad_request")
	if out := c.expect(t, "POST", "/api/alerts/test", alertBody(1, `,"channel":"heartbeat"`), 422, "validation"); code(out) != "heartbeat.url:required" {
		t.Fatal(out)
	}
}

// TestAlertList : en cours et passées ; rien sans session.
func TestAlertList(t *testing.T) {
	c, _, s, _ := signedIn(t)
	at := time.Unix(1_800_000_000, 0)
	s.store.SaveAlerts(t.Context(), []*store.Alert{
		{Problem: store.Problem{Kind: "target", Subject: "a.fr", Detail: "refused"}, Since: at},
		{Problem: store.Problem{Kind: "waf", Subject: "b.fr", Count: 120}, Since: at, Ended: at.Add(time.Hour)},
	}, at)
	want := `{"channels":0,"history":[{"id":2,"kind":"waf","subject":"b.fr","count":120,"detail":"","unstable":false,"since":1800000000,"told":0,"ended":1800003600}],` +
		`"open":[{"id":1,"kind":"target","subject":"a.fr","count":0,"detail":"refused","unstable":false,"since":1800000000,"told":0,"ended":0}]}`
	if got := strings.TrimSpace(c.list(t, "/api/alerts")); got != want {
		t.Fatal(got)
	}
	s.store.Tx(t.Context(), func(tx *sql.Tx) error { _, err := tx.Exec("DELETE FROM sessions"); return err })
	for _, r := range [][2]string{{"GET", "/api/alerts"}, {"GET", "/api/alerts/settings"}, {"PUT", "/api/alerts/settings"}, {"POST", "/api/alerts/test"}} {
		c.expect(t, r[0], r[1], "", 401, "")
	}
}
