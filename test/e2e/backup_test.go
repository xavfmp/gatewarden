package e2e

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"testing"
	"time"
)

// Sauvegarde partagée entre les deux phases (volume du banc), et sa phrase.
const (
	backupFile = "/scratch/sauvegarde.age"
	backupKey  = "phrase secrète des tests e2e" // jetable
)

// serial renvoie le numéro de série du certificat présenté pour domain par host.
func serial(host, domain string) (string, error) {
	roots, err := pebbleRoots()
	if err != nil {
		return "", err
	}
	c, err := tls.Dial("tcp", host+":443", &tls.Config{RootCAs: roots, ServerName: domain})
	if err != nil {
		return "", err
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0].SerialNumber.String(), nil
}

// health renvoie l'identifiant du processus qui sert l'interface de host.
func health(host string) (string, error) {
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://" + host + ":81/api/health")
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	return resp.Header.Get("X-Gatewarden-Instance"), nil
}

// sendBackup envoie la sauvegarde file à url avec le champ d'autorisation donné.
func (s *session) sendBackup(t *testing.T, url string, file []byte, field, value string) {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	w.WriteField(field, value)
	w.WriteField("passphrase", backupKey)
	part, _ := w.CreateFormFile("file", "x.age")
	part.Write(file)
	w.Close()
	req, _ := http.NewRequest("POST", url, &body)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("X-CSRF-Token", s.csrf)
	resp, err := s.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 202 {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("restauration : %d %s", resp.StatusCode, data)
	}
}

// restarted attend que host serve de nouveau l'interface, depuis un autre
// processus logique que before.
func restarted(t *testing.T, host, before string) {
	t.Helper()
	eventually(t, 30*time.Second, func() error {
		now, err := health(host)
		if err == nil && now == before {
			err = fmt.Errorf("pas encore redémarré")
		}
		return err
	})
}

// TestBackupRestore : restaurer ramène les sites de la sauvegarde, avec leurs
// certificats, retire ce qui a été ajouté depuis et ferme les sessions.
func TestBackupRestore(t *testing.T) {
	if os.Getenv("E2E_PHASE") != "backup" {
		t.Skip("lancé par run.sh en dernier : il redémarre Gatewarden")
	}
	s := login(t)
	original, err := serial("gatewarden", "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"password": password, "passphrase": backupKey})
	req, _ := http.NewRequest("POST", admin+"/api/backup", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", s.csrf)
	resp, err := s.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	file, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode, err)
	}
	if err := os.WriteFile(backupFile, file, 0o600); err != nil {
		t.Fatal(err)
	}

	resp, err = s.http.Get(admin + "/api/hosts")
	if err != nil {
		t.Fatal(err)
	}
	var hosts []struct {
		ID, Version int
		Domains     []string
	}
	json.NewDecoder(resp.Body).Decode(&hosts)
	resp.Body.Close()
	for _, h := range hosts {
		if h.Domains[0] == "acme.test" {
			if code, out := s.call(t, "DELETE", fmt.Sprintf("/api/hosts/%d?version=%d", h.ID, h.Version), nil); code != 200 {
				t.Fatal(code, out)
			}
		}
	}
	s.create(t, hostFor("later.test", "internal", 8080))
	serves(t, internalRoots, "later.test", false, 200, "HTTP/2.0")
	if _, err := serial("gatewarden", "acme.test"); err == nil {
		t.Fatal("acme.test encore servi")
	}

	before, err := health("gatewarden")
	if err != nil {
		t.Fatal(err)
	}
	s.sendBackup(t, admin+"/api/restore", file, "password", password)
	restarted(t, "gatewarden", before)
	if code, _ := s.call(t, "GET", "/api/me", nil); code != 401 {
		t.Fatalf("ancienne session : %d", code)
	}
	login(t).tracked(t) // logs.db, hors de la sauvegarde, reste en place
	serves(t, pebbleRoots, "acme.test", false, 200, "HTTP/2.0")
	if got, err := serial("gatewarden", "acme.test"); err != nil || got != original {
		t.Fatalf("autre certificat : %s, %v ; attendu %s", got, err, original)
	}
	if _, _, _, err := fetch(internalRoots, "later.test", false); err == nil {
		t.Fatal("later.test encore servi")
	}
}

// TestRestoreOnFreshInstall : la même sauvegarde ramène tout sur une machine
// neuve, depuis l'écran d'initialisation.
func TestRestoreOnFreshInstall(t *testing.T) {
	if os.Getenv("E2E_PHASE") != "fresh" {
		t.Skip("lancé par run.sh sur un second conteneur")
	}
	file, err := os.ReadFile(backupFile)
	if err != nil {
		t.Fatal(err)
	}
	original, err := serial("gatewarden", "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	before, err := health("fresh")
	if err != nil {
		t.Fatal(err)
	}
	s := &session{http: &http.Client{Timeout: 30 * time.Second}}
	s.sendBackup(t, "http://fresh:81/api/setup/restore", file, "token", os.Getenv("SETUP_TOKEN"))
	restarted(t, "fresh", before)
	eventually(t, 10*time.Second, func() error {
		got, err := serial("fresh", "acme.test")
		if err == nil && got != original {
			err = fmt.Errorf("autre certificat : %s", got)
		}
		return err
	})
}
