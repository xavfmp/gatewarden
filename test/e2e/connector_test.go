package e2e

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// Essais des connecteurs, en plusieurs passages de run.sh, qui les lance entre deux avec
// les fichiers donnés par l'API. Chacun est sur son réseau, que Gatewarden ne voit pas ;
// leurs cibles portent le même nom.

// connectorEndpoint est l'adresse de la machine vue des connecteurs : leur seul chemin
// vers Gatewarden.
const connectorEndpoint = "host.docker.internal:51871"

// phase saute le test hors du passage name.
func phase(t *testing.T, name string) {
	t.Helper()
	if os.Getenv("E2E_PHASE") != name {
		t.Skip("lancé par run.sh, passage " + name)
	}
}

// TestConnectorCreate : crée deux connecteurs et garde le fichier de chacun, tel quel.
func TestConnectorCreate(t *testing.T) {
	phase(t, "connector-create")
	s := login(t)
	if code, out := s.call(t, "PUT", "/api/connectors/settings", map[string]any{"endpoint": connectorEndpoint, "version": 1}); code != 200 {
		t.Fatal(code, out)
	}
	for _, name := range []string{"maison", "bureau"} {
		code, out := s.call(t, "POST", "/api/connectors", map[string]any{"name": name, "lang": "fr"})
		if code != 201 {
			t.Fatal(code, out)
		}
		if err := os.WriteFile("certs/"+name+".yml", []byte(out["compose"].(string)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// connected attend que les deux connecteurs soient vus.
func (s *session) connected(t *testing.T) {
	t.Helper()
	eventually(t, 40*time.Second, func() error {
		_, out := s.call(t, "GET", "/api/connectors", nil)
		list := out["connectors"].([]any)
		for _, c := range list {
			status := c.(map[string]any)["status"].(map[string]any)
			if status["connected"] != true || status["version"] != "dev" || status["duplicate"] == true {
				return fmt.Errorf("%v", c)
			}
		}
		if len(list) != 2 {
			return fmt.Errorf("%d connecteurs", len(list))
		}
		return nil
	})
}

// plain demande une page d'un site servi sans TLS.
func plain(domain, path string) (int, string, error) {
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Get("http://" + domain + path)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

// answers attend que le site domain réponde par la cible target.
func answers(t *testing.T, domain, target string) {
	t.Helper()
	eventually(t, 30*time.Second, func() error {
		if code, body, err := plain(domain, "/name"); err != nil || code != 200 || body != target {
			return fmt.Errorf("%s : %d %q %v", domain, code, body, err)
		}
		return nil
	})
}

// TestConnector : sites HTTP et HTTPS, WebSocket, streams, et machine du connecteur.
func TestConnector(t *testing.T) {
	phase(t, "connector")
	s := login(t)
	s.connected(t)
	remote := func(domain string, id int, target string, port int) map[string]any {
		h := hostFor(domain, "none", port)
		h["targetHost"], h["connectorId"] = target, id
		return h
	}
	// Sans connecteur, la cible est hors de portée : le banc sépare bien les réseaux.
	direct := hostFor("direct.test", "none", 8080)
	direct["targetHost"] = "cible"
	s.create(t, direct)
	if code, _, err := plain("direct.test", "/name"); err != nil || code != 502 {
		t.Fatalf("cible joignable sans connecteur : %d %v", code, err)
	}

	s.create(t, remote("maison.test", 1, "cible", 8080))
	s.create(t, remote("bureau.test", 2, "cible", 8080))
	answers(t, "maison.test", "maison")
	answers(t, "bureau.test", "bureau")
	if _, body, err := plain("maison.test", "/headers"); err != nil || !strings.Contains(body, "X-Forwarded-For: ") || !strings.Contains(body, "X-Forwarded-Host: maison.test") {
		t.Error("en-têtes reçus par la cible :", body, err)
	}

	secure := remote("maison-tls.test", 1, "cible", 8443)
	secure["scheme"], secure["skipTargetVerify"], secure["tls"], secure["http3"] = "https", true, "internal", true
	s.create(t, secure)
	eventually(t, 30*time.Second, func() error {
		status, _, body, err := fetch(internalRoots, "maison-tls.test", true)
		if err != nil || status != 200 || body != "ok" {
			return fmt.Errorf("%d %q %v", status, body, err)
		}
		return nil
	})
	// Le nom annoncé à la cible est le sien, pas celui de la porte locale.
	secure = remote("sni.test", 1, "cible", 8443)
	secure["scheme"], secure["skipTargetVerify"] = "https", true
	s.create(t, secure)
	if _, body, err := plain("sni.test", "/sni"); err != nil || body != "cible" {
		t.Errorf("nom annoncé : %q %v", body, err)
	}

	c, err := net.DialTimeout("tcp", "maison.test:80", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: maison.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatal(resp, err)
	}
	io.WriteString(c, "bonjour\n")
	if line, err := r.ReadString('\n'); err != nil || !strings.Contains(line, "bonjour") {
		t.Error("WebSocket :", line, err)
	}

	for protocol, port := range map[string]int{"tcp": 9000, "udp": 9001} {
		if code, out := s.call(t, "POST", "/api/streams", map[string]any{"name": "distant " + protocol, "protocol": protocol, "connectorId": 1,
			"listenPort": 20003, "targetHost": "cible", "targetPort": port, "enabled": true}); code != 201 {
			t.Fatal(code, out)
		}
		eventually(t, 15*time.Second, func() error {
			c, err := net.DialTimeout(protocol, "gatewarden:20003", 3*time.Second)
			if err != nil {
				return err
			}
			defer c.Close()
			return echo(c, "bonjour")
		})
	}

	// Un service de la machine du connecteur, par le nom que le fichier prévoit.
	var port int
	fmt.Sscan(os.Getenv("HOST_PORT"), &port)
	s.create(t, remote("machine.test", 2, "host.docker.internal", port))
	answers(t, "machine.test", "machine")

	for target, want := range map[string]string{"cible": "", "inconnue": "target_unknown"} {
		if _, out := s.call(t, "POST", "/api/connectors/1/test", map[string]any{"protocol": "tcp", "targetHost": target, "targetPort": 8080}); out["code"] != want {
			t.Errorf("essai de %s : %v", target, out)
		}
	}
	if _, out := s.call(t, "POST", "/api/connectors/1/test", map[string]any{"protocol": "tcp", "targetHost": "cible", "targetPort": 9}); out["code"] != "target_refused" {
		t.Error(out)
	}
}

// TestConnectorDown : un connecteur arrêté se voit, ses sites échouent vite, et les
// autres n'en souffrent pas.
func TestConnectorDown(t *testing.T) {
	phase(t, "connector-down")
	s := login(t)
	eventually(t, 30*time.Second, func() error {
		_, out := s.call(t, "GET", "/api/connectors", nil)
		if fmt.Sprint(out["connectors"].([]any)[0].(map[string]any)["status"].(map[string]any)["connected"]) != "false" {
			return fmt.Errorf("encore connecté")
		}
		return nil
	})
	// D'abord Gatewarden patiente, au cas où le connecteur redémarre ; puis il répond
	// aussitôt.
	eventually(t, 40*time.Second, func() error {
		start := time.Now()
		if code, _, err := plain("maison.test", "/name"); err != nil || code != 502 || time.Since(start) > time.Second {
			return fmt.Errorf("%d %v en %v", code, err, time.Since(start))
		}
		return nil
	})
	answers(t, "bureau.test", "bureau")
}

// TestConnectorBack : après un retour du connecteur, un redémarrage de Gatewarden ou une
// restauration, tout repart sans toucher à la machine distante.
func TestConnectorBack(t *testing.T) {
	phase(t, "connector-back")
	login(t).connected(t)
	answers(t, "maison.test", "maison")
	answers(t, "bureau.test", "bureau")
	c, err := net.DialTimeout("tcp", "gatewarden:20003", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := echo(c, "bonjour"); err != nil {
		t.Error("stream :", err)
	}
}
