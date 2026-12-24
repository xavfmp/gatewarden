package e2e

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

const (
	portalURL = "https://auth.portal.test"
	siteA     = "https://photos.site-a.test"
	siteB     = "https://files.site-b.test"
)

// visitor est le navigateur d'un membre : il garde ses cookies et suit les
// redirections.
type visitor struct{ http *http.Client }

// newVisitor ouvre un navigateur vierge, en HTTP/2 ou en HTTP/3.
func newVisitor(t *testing.T, h3 bool) *visitor {
	t.Helper()
	var roots *x509.CertPool
	eventually(t, 20*time.Second, func() (err error) { // Caddy la crée avec le premier site
		roots, err = internalRoots()
		return err
	})
	config := &tls.Config{RootCAs: roots}
	var transport http.RoundTripper = &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: true}
	if h3 {
		t3 := &http3.Transport{TLSClientConfig: config}
		t.Cleanup(func() { t3.Close() })
		transport = t3
	}
	jar, _ := cookiejar.New(nil)
	return &visitor{&http.Client{Jar: jar, Transport: transport, Timeout: 20 * time.Second}}
}

// open ouvre une page et renvoie le code, l'adresse finale et le contenu.
func (v *visitor) open(url string) (int, string, string, error) {
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Accept", "text/html")
	resp, err := v.http.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Request.URL.String(), string(body), err
}

// post envoie body au portail, comme sa page.
func (v *visitor) post(t *testing.T, path string, body any) int {
	t.Helper()
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", portalURL+path, bytes.NewReader(data))
	req.Header.Set("Origin", portalURL)
	resp, err := v.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// lands vérifie où mène url : le code et le début de l'adresse finale.
func (v *visitor) lands(t *testing.T, url string, status int, at string) string {
	t.Helper()
	var body string
	eventually(t, 15*time.Second, func() error {
		code, final, b, err := v.open(url)
		if err != nil {
			return err
		}
		if code != status || !strings.HasPrefix(final, at) {
			return fmt.Errorf("%s : %d %s au lieu de %d %s", url, code, final, status, at)
		}
		body = b
		return nil
	})
	return body
}

// TestPortal suit un membre : invitation, mot de passe, deux sites de domaines
// différents ouverts sans se reconnecter, déconnexion, puis accès retiré.
func TestPortal(t *testing.T) {
	if os.Getenv("E2E_PHASE") != "" {
		t.Skip("phase suivante")
	}
	s := login(t)
	site := func(domain, access string) map[string]any {
		h := hostFor(domain, "internal", 8080)
		h["forceHttps"], h["access"] = true, access
		return h
	}
	if code, out := s.call(t, "POST", "/api/hosts", site("photos.site-a.test", "members")); code != 422 {
		t.Fatalf("site réservé sans portail : %d %v", code, out)
	}
	portal := hostFor("auth.portal.test", "internal", 0)
	portal["kind"], portal["forceHttps"] = "portal", true
	s.create(t, portal)
	s.create(t, site("photos.site-a.test", "members"))
	b := site("files.site-b.test", "selected")
	b["accessGroups"] = []string{"famille"}
	s.create(t, b)

	code, member := s.call(t, "POST", "/api/members", map[string]any{"name": "alice", "groups": []string{"famille"}})
	if code != 201 {
		t.Fatal(code, member)
	}
	code, invite := s.call(t, "POST", "/api/members/1/invite", nil)
	if code != 200 {
		t.Fatal(code, invite)
	}
	token := strings.TrimPrefix(invite["url"].(string), portalURL+"/#invite=")

	// Toutes les connexions viennent de la même adresse : trois suffisent, la limite
	// est de cinq échecs.
	for _, h3 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http3=%v", h3), func(t *testing.T) {
			v := newVisitor(t, h3)
			page := v.lands(t, siteA+"/headers?x=1", 200, portalURL+"/?")
			if !strings.Contains(page, "/assets/portal-") {
				t.Fatal("page de connexion absente", page)
			}
			if !h3 {
				if code := v.post(t, "/api/invite/password", map[string]string{"token": token, "password": password}); code != 200 {
					t.Fatal("invitation", code)
				}
			} else if code := v.post(t, "/api/login", map[string]string{"name": "alice", "password": password}); code != 200 {
				t.Fatal("connexion", code)
			}
			seen := v.lands(t, siteA+"/headers?x=1", 200, siteA+"/headers?x=1")
			if !strings.Contains(seen, "Remote-User: alice") || strings.Contains(seen, "gw_") {
				t.Fatal("en-têtes reçus par la cible", seen)
			}
			v.lands(t, siteB+"/", 200, siteB+"/")

			if code := v.post(t, "/api/logout", nil); code != 200 {
				t.Fatal("déconnexion", code)
			}
			v.lands(t, siteA+"/", 200, portalURL+"/?")
			v.lands(t, siteB+"/", 200, portalURL+"/?")
		})
	}

	v := newVisitor(t, false)
	if code := v.post(t, "/api/login", map[string]string{"name": "alice", "password": password}); code != 200 {
		t.Fatal(code)
	}
	v.lands(t, siteB+"/", 200, siteB+"/")
	if code, out := s.call(t, "PUT", "/api/members/1", map[string]any{"name": "alice", "groups": []string{"famille"}, "enabled": false, "version": 1}); code != 200 {
		t.Fatal(code, out)
	}
	// Aucun délai de grâce n'est admis : la requête suivante est refusée.
	if _, final, _, err := v.open(siteB + "/"); err != nil || !strings.HasPrefix(final, portalURL+"/?") {
		t.Fatal("membre désactivé encore admis", final, err)
	}
	// L'administration n'est pas servie par le portail.
	for _, path := range []string{"/api/hosts", "/api/setup", "/index.html"} {
		if code, _, _, err := v.open(portalURL + path); err != nil || code != 404 {
			t.Fatal(path, code, err)
		}
	}
}
