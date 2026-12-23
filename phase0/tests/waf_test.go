// WAF Coraza avec OWASP CRS : il bloque les attaques sans gêner le trafic normal.
package phase0

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// loadWAF charge site.test derrière le WAF et renvoie un client prêt à l'emploi.
func loadWAF(t *testing.T) *http.Client {
	t.Helper()
	mustLoad(t, baseConfig([]any{proxyRoute("site.test", wafHandler())}))
	c := newClient(t, false, nil)
	getEventually(t, c, "https://site.test/")
	c.Timeout = 30 * time.Second
	return c
}

// status renvoie le code d'une réponse et la ferme.
func status(t *testing.T, resp *http.Response, err error) int {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestWAFBlocksInjection : une injection SQL évidente est refusée.
func TestWAFBlocksInjection(t *testing.T) {
	c := loadWAF(t)
	resp, err := c.Get("https://site.test/?q=1%27%20OR%20%271%27%3D%271")
	if code := status(t, resp, err); code != http.StatusForbidden {
		t.Fatalf("statut %d, attendu 403", code)
	}
}

// TestWAFAllowsNormal : des requêtes ordinaires ne sont pas des faux positifs.
func TestWAFAllowsNormal(t *testing.T) {
	c := loadWAF(t)
	for _, url := range []string{"https://site.test/", "https://site.test/?q=bonjour%20le%20monde"} {
		resp, err := c.Get(url)
		if code := status(t, resp, err); code != http.StatusOK {
			t.Errorf("GET %s : %d", url, code)
		}
	}
	body := `{"nom":"L'Haÿ","note":"select the best option"}`
	resp, err := c.Post("https://site.test/", "application/json", strings.NewReader(body))
	if code := status(t, resp, err); code != http.StatusOK {
		t.Errorf("POST JSON : %d", code)
	}
}

// openWebSocket établit la bascule de protocole sur /ws (HTTP/1.1) et renvoie
// le flux bidirectionnel.
func openWebSocket(t *testing.T) io.ReadWriteCloser {
	t.Helper()
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: internalRoots(t)}}
	t.Cleanup(tr.CloseIdleConnections)
	req, err := http.NewRequest("GET", "https://site.test/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	// RoundTrip sans délai global : un Timeout couperait le flux après la bascule.
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("statut %d, attendu 101", resp.StatusCode)
	}
	rw := resp.Body.(io.ReadWriteCloser)
	t.Cleanup(func() { rw.Close() })
	return rw
}

// echo envoie une ligne et vérifie qu'elle revient en moins de 5 s.
func echo(t *testing.T, rw io.ReadWriter, line string) {
	t.Helper()
	if _, err := io.WriteString(rw, line+"\n"); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(rw).ReadString('\n')
		got <- s
	}()
	select {
	case s := <-got:
		if s != line+"\n" {
			t.Fatalf("écho %q, attendu %q", s, line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pas d'écho")
	}
}

// TestWAFWebSocket : une WebSocket traverse le WAF dans les deux sens.
func TestWAFWebSocket(t *testing.T) {
	loadWAF(t)
	ws := openWebSocket(t)
	echo(t, ws, "un")
	echo(t, ws, "deux")
}

// TestWAFSSE : le premier événement d'un flux arrive sans attendre la fin.
func TestWAFSSE(t *testing.T) {
	c := loadWAF(t)
	start := time.Now()
	resp, err := c.Get("https://site.test/sse")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || line != "data: 0\n" {
		t.Fatalf("statut %d, ligne %q, erreur %v", resp.StatusCode, line, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("premier événement après %v : le WAF met le flux en tampon", d)
	}
}

// TestWAFUpload20MB : un fichier de 20 Mio envoyé comme par un navigateur
// (multipart/form-data) est transmis en entier.
func TestWAFUpload20MB(t *testing.T) {
	c := loadWAF(t)
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	part, err := w.CreateFormFile("fichier", "a.bin")
	if err != nil {
		t.Fatal(err)
	}
	part.Write(make([]byte, 20<<20))
	w.Close()
	size := strconv.Itoa(body.Len())
	resp, err := c.Post("https://site.test/upload", w.FormDataContentType(), &body)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(got) != size {
		t.Fatalf("statut %d, reçu %q, attendu %s octets", resp.StatusCode, got, size)
	}
}

// TestWAFRejectsDisallowedTypeFast : un type de contenu interdit par CRS est
// refusé sans analyser le corps. Sinon 1 Mio coûte environ 10 s de processeur,
// ce qui permettrait de saturer le proxy avec quelques requêtes.
func TestWAFRejectsDisallowedTypeFast(t *testing.T) {
	c := loadWAF(t)
	start := time.Now()
	resp, err := c.Post("https://site.test/upload", "application/octet-stream",
		bytes.NewReader(bytes.Repeat([]byte("bonjour "), 1<<17)))
	if code := status(t, resp, err); code != http.StatusForbidden {
		t.Fatalf("statut %d, attendu 403", code)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("refus en %v, attendu moins d'une seconde", d)
	}
}

// wafHandler renvoie le handler WAF : réglages recommandés de Coraza puis OWASP
// CRS, en mode blocage (les réglages recommandés ne font que détecter).
func wafHandler() map[string]any {
	return map[string]any{
		"handler":        "waf",
		"load_owasp_crs": true,
		"directives": strings.Join([]string{
			"Include @coraza.conf-recommended",
			"Include @crs-setup.conf.example",
			// Blocage dès la phase 1 (en-têtes) : une requête déjà condamnée
			// n'a pas son corps analysé.
			`SecAction "id:900120,phase:1,pass,nolog,setvar:tx.early_blocking=1"`,
			// Hors fichiers, 1 Mio au plus : au-delà, l'analyse coûte trop cher.
			// Placées avant CRS pour refuser sans exécuter ses règles. La première
			// compte les paramètres (JSON, formulaires, champs multipart), la
			// seconde les corps sans paramètres (XML, texte).
			`SecRule ARGS_COMBINED_SIZE "@gt 1048576" "id:1001,phase:2,deny,status:413,log,msg:'Corps trop gros'"`,
			`SecRule REQUEST_HEADERS:Content-Type "!@beginsWith multipart/form-data" "id:1002,phase:2,deny,status:413,log,msg:'Corps trop gros',chain"`,
			`SecRule REQUEST_BODY_LENGTH "@gt 1048576"`,
			"Include @owasp_crs/*.conf",
			"SecRuleEngine On",
			// Par défaut, Coraza rejette (413) tout corps de plus de 12,5 Mio.
			// Ici 100 Mio ; au-delà, la requête reste rejetée.
			"SecRequestBodyLimit 104857600",
		}, "\n"),
	}
}
