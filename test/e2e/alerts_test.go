package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// ntfyToken est le jeton du serveur ntfy du banc (voir docker-compose.yml).
const ntfyToken = "tk_e2e0jeton0ntfy0gatewarden0abc"

// ownURL rend le serveur s joignable par les autres conteneurs du banc.
func ownURL(t *testing.T) (*httptest.Server, *http.ServeMux) {
	t.Helper()
	c, err := net.Dial("udp", "gatewarden:9")
	if err != nil {
		t.Fatal(err)
	}
	ip := c.LocalAddr().(*net.UDPAddr).IP.String()
	c.Close()
	l, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s := httptest.NewUnstartedServer(mux)
	s.Listener.Close()
	s.Listener = l
	s.Start()
	t.Cleanup(s.Close)
	return s, mux
}

// mails renvoie les e-mails reçus par Mailpit : sujets et textes.
func mails(to string) (string, error) {
	resp, err := http.Get("http://mailpit:8025/api/v1/search?query=" + url.QueryEscape("to:"+to))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var list struct {
		Messages []struct{ ID, Subject string }
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return "", err
	}
	all := ""
	for _, m := range list.Messages {
		resp, err := http.Get("http://mailpit:8025/api/v1/message/" + m.ID)
		if err != nil {
			return "", err
		}
		var mail struct{ Text string }
		err = json.NewDecoder(resp.Body).Decode(&mail)
		resp.Body.Close()
		if err != nil {
			return "", err
		}
		all += m.Subject + "\n" + strings.ReplaceAll(mail.Text, "\r\n", "\n") + "\n"
	}
	return all, nil
}

// pushes renvoie les messages du sujet topic sur le serveur ntfy.
func pushes(topic string) (string, error) {
	req, _ := http.NewRequest("GET", "http://ntfy/"+topic+"/json?poll=1", nil)
	req.Header.Set("Authorization", "Bearer "+ntfyToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	all := ""
	for lines := bufio.NewScanner(resp.Body); lines.Scan(); {
		var m struct{ Title, Message string }
		json.Unmarshal(lines.Bytes(), &m)
		all += m.Title + "\n" + m.Message + "\n"
	}
	return all, nil
}

// alertsOf ne laisse que les sortes kinds et les sites sites, prévenus par e-mail à to ;
// sans to, plus rien ne part.
func (s *session) alertsOf(t *testing.T, to string, kinds, sites []string) {
	t.Helper()
	resp, err := s.http.Get(admin + "/api/hosts")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var hosts []struct {
		ID      int64
		Domains []string
	}
	json.NewDecoder(resp.Body).Decode(&hosts)
	ignored, off := []int64{}, []string{}
	for _, h := range hosts {
		if !slices.Contains(sites, h.Domains[0]) {
			ignored = append(ignored, h.ID)
		}
	}
	for _, kind := range []string{"connector", "target", "certificate", "errors", "waf", "config", "crowdsec", "disk"} {
		if !slices.Contains(kinds, kind) {
			off = append(off, kind)
		}
	}
	_, a := s.call(t, "GET", "/api/alerts/settings", nil)
	a["lang"], a["zone"], a["ignoredHosts"], a["off"] = "fr", "Europe/Paris", ignored, off
	a["email"] = map[string]any{"enabled": to != "", "host": "mailpit", "port": 1025, "security": "none", "from": "gatewarden@exemple.test", "to": []string{to}}
	if code, out := s.call(t, "PUT", "/api/alerts/settings", a); code != 200 {
		t.Fatal(code, out)
	}
}

const cutMail = "coupure@exemple.test"

// announced compte les messages où un problème de « maison » est nouveau.
func announced(t *testing.T) (count int, all string) {
	t.Helper()
	all, err := mails(cutMail)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range strings.Split(all, "Nouveau :\n")[1:] {
		part, _, _ = strings.Cut(part, "\n\n")
		if strings.Contains(part, "maison") {
			count++
		}
	}
	return count, all
}

// TestAlertsWatchConnector : surveille le connecteur « maison » et ses sites.
func TestAlertsWatchConnector(t *testing.T) {
	phase(t, "alerts-watch")
	s := login(t)
	s.connected(t)
	s.alertsOf(t, cutMail, []string{"connector", "target"}, []string{"maison.test", "maison-tls.test", "sni.test"})
}

// TestAlertsConnectorDown : connecteur coupé, un seul message, sans un mot par site.
func TestAlertsConnectorDown(t *testing.T) {
	phase(t, "alerts-down")
	eventually(t, 60*time.Second, func() error {
		if n, all := announced(t); n == 0 {
			return fmt.Errorf("pas de message : %s", all)
		}
		return nil
	})
	time.Sleep(8 * time.Second) // huit « minutes » : une cible aurait eu le temps d'alerter
	if n, all := announced(t); n != 1 || strings.Contains(all, "maison.test") || strings.Contains(all, "sni.test") {
		t.Fatal(n, all)
	}
}

// TestAlertsRestarted : redémarré pendant la panne, Gatewarden ne l'annonce pas deux fois.
func TestAlertsRestarted(t *testing.T) {
	phase(t, "alerts-restarted")
	s := login(t)
	time.Sleep(12 * time.Second) // plus que le délai d'une alerte de connecteur
	if n, all := announced(t); n != 1 {
		t.Fatal(n, all)
	}
	if _, out := s.call(t, "GET", "/api/alerts", nil); !strings.Contains(fmt.Sprint(out["open"]), "maison") {
		t.Fatal("alerte perdue au redémarrage :", out)
	}
}

// TestAlertsConnectorBack : le retour est annoncé ; la suite du banc n'envoie plus rien.
func TestAlertsConnectorBack(t *testing.T) {
	phase(t, "alerts-back")
	s := login(t)
	eventually(t, 90*time.Second, func() error {
		if _, all := announced(t); !strings.Contains(all, "Réglé :") {
			return fmt.Errorf("pas de retour annoncé : %s", all)
		}
		return nil
	})
	_, all := announced(t)
	t.Log(all)
	s.alertsOf(t, "", nil, nil)
}

// TestAlerts : une cible tombe puis revient ; l'e-mail, ntfy et le webhook le disent, et le
// signe de vie bat. Dans ce banc, une « minute » des alertes dure une seconde.
func TestAlerts(t *testing.T) {
	s := login(t)
	host := s.create(t, hostFor("alert.test", "none", 9)) // rien n'écoute sur ce port

	server, mux := ownURL(t)
	var mu sync.Mutex
	hooks, beats, auth := "", 0, ""
	mux.HandleFunc("POST /chemin-secret-e2e", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		hooks, auth = hooks+string(body)+"\n", r.Header.Get("Authorization")
	})
	mux.HandleFunc("GET /vie", func(http.ResponseWriter, *http.Request) { mu.Lock(); beats++; mu.Unlock() })
	hooked := func() (string, error) { mu.Lock(); defer mu.Unlock(); return hooks, nil }

	// Les autres sites du banc, dont certains sont en panne exprès, sont laissés de côté.
	resp, err := s.http.Get(admin + "/api/hosts")
	if err != nil {
		t.Fatal(err)
	}
	var hosts []struct{ ID float64 }
	json.NewDecoder(resp.Body).Decode(&hosts)
	resp.Body.Close()
	ignored := []float64{}
	for _, h := range hosts {
		if h.ID != host["id"].(float64) {
			ignored = append(ignored, h.ID)
		}
	}
	settings := map[string]any{"lang": "fr", "zone": "Europe/Paris", "wafThreshold": 100, "ignoredHosts": ignored, "version": 1,
		"off":     []string{"connector", "certificate", "errors", "waf", "config", "crowdsec", "disk"},
		"email":   map[string]any{"enabled": true, "host": "mailpit", "port": 1025, "security": "none", "from": "gatewarden@exemple.test", "to": []string{"alertes@exemple.test"}},
		"ntfy":    map[string]any{"enabled": true, "server": "http://ntfy", "topic": "gatewarden-e2e"},
		"webhook": map[string]any{"enabled": true}, "heartbeat": map[string]any{"enabled": true},
		"token": "tk_mauvais", "webhookUrl": server.URL + "/chemin-secret-e2e", "authorization": "Bearer entete-secret-e2e", "heartbeatUrl": server.URL + "/vie"}
	try := func(channel string) (int, map[string]any) {
		settings["channel"] = channel
		return s.call(t, "POST", "/api/alerts/test", settings)
	}
	if code, out := try("ntfy"); code != 422 || out["error"] != "alert_auth" {
		t.Fatal("mauvais jeton :", code, out)
	}
	settings["token"] = ntfyToken
	for _, channel := range []string{"email", "ntfy", "webhook", "heartbeat"} {
		if code, out := try(channel); code != 200 {
			t.Fatal(channel, code, out)
		}
	}
	if code, out := s.call(t, "PUT", "/api/alerts/settings", settings); code != 200 {
		t.Fatal(code, out)
	}

	channels := map[string]func() (string, error){"email": func() (string, error) { return mails("alertes@exemple.test") },
		"ntfy": func() (string, error) { return pushes("gatewarden-e2e") }, "webhook": hooked}
	received := func(what string) {
		t.Helper()
		for name, read := range channels {
			// Une heure des alertes passe en une minute : le plafond d'envois a pu jouer.
			eventually(t, 90*time.Second, func() error {
				if got, err := read(); err != nil || !strings.Contains(got, what) {
					return fmt.Errorf("%s sans %q : %s %v", name, what, got, err)
				}
				return nil
			})
		}
	}
	received("essai")
	received("alert.test")
	if _, out := s.call(t, "GET", "/api/alerts", nil); !strings.Contains(fmt.Sprint(out["open"]), "alert.test") || out["channels"] != 3.0 {
		t.Error(out)
	}
	host["targetPort"] = 8080
	if code, out := s.call(t, "PUT", fmt.Sprintf("/api/hosts/%v", host["id"]), host); code != 200 {
		t.Fatal(code, out)
	}
	eventually(t, 90*time.Second, func() error {
		if got, _ := hooked(); !strings.Contains(got, `"status":"solved"`) {
			return fmt.Errorf("pas de retour annoncé : %s", got)
		}
		return nil
	})
	received("églé")
	mu.Lock()
	if beats < 2 || auth != "Bearer entete-secret-e2e" {
		t.Error("signe de vie :", beats, "en-tête :", auth)
	}
	t.Log(hooks)
	mu.Unlock()
	mail, _ := mails("alertes@exemple.test")
	t.Log(mail)

	_, out := s.call(t, "GET", "/api/alerts/settings", nil)
	for name := range channels {
		if status, _ := out["status"].(map[string]any)[name].(map[string]any); status["code"] != "" {
			t.Error(name, out["status"])
		}
	}
	for _, name := range []string{"email", "ntfy", "webhook", "heartbeat"} { // la suite du banc n'envoie plus rien
		out[name].(map[string]any)["enabled"] = false
	}
	if code, out := s.call(t, "PUT", "/api/alerts/settings", out); code != 200 {
		t.Fatal(code, out)
	}
}
