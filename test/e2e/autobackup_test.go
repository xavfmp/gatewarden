package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	autoFile = "/scratch/auto.age" // copie téléchargée, restaurée ensuite sur une machine neuve
	lateMail = "sauvegardes@exemple.test"
)

// auto lit l'état des sauvegardes automatiques.
func (s *session) auto(t *testing.T) map[string]any {
	t.Helper()
	code, out := s.call(t, "GET", "/api/backup/auto", nil)
	if code != 200 {
		t.Fatal(code, out)
	}
	return out
}

// TestAutoBackup : une sauvegarde rangée dans un dossier, chez OpenSSH, Versity S3 et rclone.
func TestAutoBackup(t *testing.T) {
	phase(t, "auto-backup")
	s := login(t)
	_, key := s.call(t, "POST", "/api/backup/auto/key", map[string]any{})
	if err := os.WriteFile("/keys/gatewarden", []byte(key["publicKey"].(string)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := s.auto(t)
	sftp := map[string]any{"enabled": true, "host": "sftp", "port": 22, "user": "gatewarden", "dir": "copies/nuit"}
	a["folder"] = map[string]any{"enabled": true}
	a["sftp"] = sftp
	a["s3"] = map[string]any{"enabled": true, "endpoint": "http://s3:7070", "region": "gra", "bucket": "copies", "prefix": "nuit", "accessKey": "gatewarden-e2e"}
	a["webdav"] = map[string]any{"enabled": true, "url": "https://webdav/nuit", "username": "gatewarden"}
	a["s3Secret"], a["webdavPassword"], a["passphrase"], a["password"], a["zone"] = "cle-secrete-s3-e2e", "mot-de-passe-webdav-e2e", backupKey, password, "Europe/Paris"
	try := func(name string) (int, map[string]any) {
		a["destination"] = name
		return s.call(t, "POST", "/api/backup/auto/test", a)
	}
	// Le serveur SSH présente sa clé ; rien ne passe avant qu'elle soit acceptée.
	code, out := try("sftp")
	if code != 422 || out["error"] != "backup_host_key" {
		t.Fatal(code, out)
	}
	sftp["hostKey"] = out["hostKey"]
	for _, name := range []string{"folder", "sftp", "s3", "webdav"} {
		if code, out := try(name); code != 200 || out["warning"] != "" {
			t.Fatal(name, code, out)
		}
	}
	a["s3Secret"] = "fausse"
	if code, out := try("s3"); code != 422 || out["error"] != "backup_auth" {
		t.Error(code, out)
	}
	a["s3Secret"] = "cle-secrete-s3-e2e"
	if code, out := s.call(t, "PUT", "/api/backup/auto", a); code != 200 {
		t.Fatal(code, out)
	}
	// Une destination neuve n'attend pas la nuit.
	eventually(t, 60*time.Second, func() error {
		states := s.auto(t)["states"].(map[string]any)
		for name, state := range states {
			if v := state.(map[string]any); v["okAt"] == 0.0 || v["code"] != "" {
				return fmt.Errorf("%s : %v", name, v)
			}
		}
		if len(states) != 4 {
			return fmt.Errorf("états : %v", states)
		}
		return nil
	})

	resp, err := s.http.Get(admin + "/api/backup/files")
	if err != nil {
		t.Fatal(err)
	}
	var copies []struct {
		Destination string
		Files       []struct{ Name string }
	}
	json.NewDecoder(resp.Body).Decode(&copies)
	resp.Body.Close()
	var first []byte
	for _, c := range copies {
		if len(c.Files) != 1 {
			t.Fatalf("%s : %v", c.Destination, c.Files)
		}
		body, _ := json.Marshal(map[string]string{"destination": c.Destination, "name": c.Files[0].Name, "password": password})
		req, _ := http.NewRequest("POST", admin+"/api/backup/files/download", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", s.csrf)
		resp, err := s.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		file, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || !bytes.HasPrefix(file, []byte("age-encryption.org/v1")) {
			t.Fatal(c.Destination, resp.StatusCode, err)
		}
		if first == nil {
			first = file
		} else if !bytes.Equal(first, file) {
			t.Errorf("%s : copie différente", c.Destination)
		}
	}
	if err := os.WriteFile(autoFile, first, 0o600); err != nil {
		t.Fatal(err)
	}
	s.alertsOf(t, lateMail, []string{"backup"}, nil)
}

// TestAutoBackupLate : S3 arrêté et dernière réussite trop vieille, un message part ;
// les autres destinations ne sont pas dérangées.
func TestAutoBackupLate(t *testing.T) {
	phase(t, "auto-late")
	eventually(t, 90*time.Second, func() error {
		all, err := mails(lateMail)
		if err == nil && !strings.Contains(all, "aucune sauvegarde vers S3 depuis plus de 30 heures (serveur injoignable)") {
			err = fmt.Errorf("pas d'alerte : %s", all)
		}
		return err
	})
	if all, _ := mails(lateMail); strings.Contains(all, "SFTP") || strings.Contains(all, "WebDAV") {
		t.Error(all)
	}
}

// TestAutoBackupBack : S3 revenu, la sauvegarde suivante réussit et l'alerte se ferme.
func TestAutoBackupBack(t *testing.T) {
	phase(t, "auto-back")
	s := login(t)
	eventually(t, 120*time.Second, func() error {
		all, err := mails(lateMail)
		if err == nil && !strings.Contains(all, "sauvegarde faite vers S3") {
			err = fmt.Errorf("pas de retour : %s ; %v", all, s.auto(t)["states"])
		}
		return err
	})
	s.alertsOf(t, "", nil, nil)
	entries, err := os.ReadDir("/backups")
	if err != nil || slices.ContainsFunc(entries, func(e os.DirEntry) bool { return !strings.HasSuffix(e.Name(), ".age") }) {
		t.Error(entries, err)
	}
}
