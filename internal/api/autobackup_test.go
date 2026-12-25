package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/autobackup"
	"gatewarden/internal/store"
)

// fakeBackups compte les demandes.
type fakeBackups struct{ asked int }

func (f *fakeBackups) Now() bool     { f.asked++; return f.asked == 1 }
func (f *fakeBackups) Running() bool { return f.asked > 0 }

// autoClient est un client connecté dont le routeur a des sauvegardes automatiques.
func autoClient(t *testing.T) (*client, *Service, *fakeBackups) {
	c, _, s, now := server(t)
	f := &fakeBackups{}
	c.h = NewRouter(s, RouterConfig{SetupToken: "jeton", Now: func() time.Time { return *now }, DataDir: t.TempDir(), Backups: f})
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	c.expect(t, "POST", "/api/login", loginBody, 200, "")
	return c, s, f
}

const accountPassword = "un mot de passe long"

// autoBody est une saisie ; extra remplace ou ajoute des champs.
func autoBody(version int, extra string) string {
	return fmt.Sprintf(`{"hour":3,"zone":"Europe/Paris","keep":{"days":7,"weeks":4,"months":6},"version":%d,"password":%q%s}`, version, accountPassword, extra)
}

// TestAutoBackupSettings : mot de passe exigé, secrets jamais rendus ni envoyés ailleurs.
func TestAutoBackupSettings(t *testing.T) {
	c, s, fake := autoClient(t)
	const path = "/api/backup/auto"
	s3 := `,"s3":{"enabled":true,"endpoint":"https://s3.fr/","bucket":"b","accessKey":"AK"}`
	full := s3 + `,"passphrase":"une phrase secrète ","s3Secret":"tres-secret"`
	c.expect(t, "POST", path+"/run", "{}", 422, "backup_no_destination")
	c.expect(t, "PUT", path, strings.Replace(autoBody(1, full), accountPassword, "faux", 1), 401, "invalid_credentials")
	c.expect(t, "PUT", path, autoBody(1, s3), 422, "validation")
	out := c.expect(t, "PUT", path, autoBody(1, full), 200, "")
	text, _ := json.Marshal(out)
	for _, secret := range []string{"une phrase", "tres-secret", "installation"} {
		if strings.Contains(string(text), secret) {
			t.Error("rendu :", secret)
		}
	}
	if out["hasPassphrase"] != true || out["hasS3Secret"] != true || out["next"] == float64(0) || out["states"].(map[string]any)["s3"] == nil {
		t.Fatal(out)
	}
	c.expect(t, "PUT", path, autoBody(1, s3), 409, "stale")
	c.expect(t, "PUT", path, autoBody(2, s3), 200, "") // les secrets sont gardés
	a, _ := s.store.AutoBackup(t.Context())
	if a.Secrets.S3Secret != "tres-secret" || a.Secrets.Passphrase != "une phrase secrète " || a.S3.Endpoint != "https://s3.fr" {
		t.Fatal(a)
	}
	// Vers un autre serveur, le secret est à ressaisir.
	c.expect(t, "PUT", path, autoBody(3, strings.Replace(s3, "s3.fr", "pirate.fr", 1)), 422, "validation")

	c.expect(t, "POST", path+"/check", `{"passphrase":"une phrase secrète"}`, 422, "backup_passphrase")
	c.expect(t, "POST", path+"/check", `{"passphrase":"une phrase secrète "}`, 200, "")
	c.expect(t, "POST", path+"/run", "{}", 202, "")
	c.expect(t, "POST", path+"/run", "{}", 409, "backup_busy")
	if fake.asked != 2 {
		t.Error(fake.asked)
	}
	// Changer d'adresse remet l'état à zéro ; le journal ne cite aucun secret.
	states, _ := s.store.BackupStates(t.Context())
	s.store.BackupDone(t.Context(), store.BackupS3, states[store.BackupS3].Token, "x", 1, "", time.Now())
	out = c.expect(t, "PUT", path, autoBody(3, strings.Replace(s3, `"b"`, `"c"`, 1)), 200, "")
	if out["states"].(map[string]any)["s3"].(map[string]any)["okName"] != "" {
		t.Error(out["states"])
	}
	audit := c.list(t, "/api/audit")
	if !strings.Contains(audit, "backup.settings") || strings.Contains(audit, "secret") {
		t.Error(audit)
	}
	for range 5 {
		c.expect(t, "POST", path+"/check", `{"passphrase":"non"}`, 422, "backup_passphrase")
	}
	c.expect(t, "POST", path+"/check", `{"passphrase":"une phrase secrète "}`, 429, "throttled")
	c.cookie = nil
	for _, route := range []string{"GET " + path, "PUT " + path, "POST " + path + "/test", "POST " + path + "/key", "POST " + path + "/run",
		"POST " + path + "/check", "GET /api/backup/files", "POST /api/backup/files/download"} {
		method, to, _ := strings.Cut(route, " ")
		c.expect(t, method, to, "{}", 401, "unauthorized")
	}
}

// TestAutoBackupSFTP : la clé est créée ici, et l'empreinte du serveur doit être acceptée.
func TestAutoBackupSFTP(t *testing.T) {
	c, s, _ := autoClient(t)
	sftp := `,"passphrase":"une phrase secrète","sftp":{"enabled":true,"host":"127.0.0.1","port":1,"user":"u","dir":"","hostKey":""}`
	c.expect(t, "POST", "/api/backup/auto/test", autoBody(1, sftp+`,"destination":"sftp"`), 422, "validation") // pas de clé
	out := c.expect(t, "POST", "/api/backup/auto/key", "{}", 200, "")
	public := out["publicKey"].(string)
	if !strings.HasPrefix(public, "ssh-ed25519 ") {
		t.Fatal(public)
	}
	c.expect(t, "POST", "/api/backup/auto/key", "{}", 409, "stale")
	c.expect(t, "POST", "/api/backup/auto/key", `{"renew":true,"password":"faux"}`, 401, "invalid_credentials")
	c.expect(t, "POST", "/api/backup/auto/test", autoBody(1, sftp+`,"destination":"sftp"`), 422, "backup_unreachable")
	c.expect(t, "PUT", "/api/backup/auto", autoBody(1, sftp), 422, "validation") // empreinte pas acceptée
	known := strings.Replace(sftp, `"hostKey":""`, `"hostKey":"`+strings.TrimSuffix(public, " gatewarden")+`"`, 1)
	out = c.expect(t, "PUT", "/api/backup/auto", autoBody(1, known), 200, "")
	if out["publicKey"] != public || !strings.HasPrefix(out["fingerprint"].(string), "SHA256:") {
		t.Fatal(out)
	}
	out = c.expect(t, "POST", "/api/backup/auto/key", `{"renew":true,"password":"`+accountPassword+`"}`, 200, "")
	if a, _ := s.store.AutoBackup(t.Context()); out["publicKey"] == public || autobackup.PublicKey(a.Secrets.SSHKey) != out["publicKey"] {
		t.Fatal(out)
	}
}

// TestBackupCopies : seules les copies de cette installation sont listées et téléchargées.
func TestBackupCopies(t *testing.T) {
	c, s, _ := autoClient(t)
	a, _ := s.store.AutoBackup(t.Context())
	mine := autobackup.Name(a.Installation, time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC))
	other := autobackup.Name("ffffffff", time.Now())
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("list-type") {
			fmt.Fprintf(w, "<R><Contents><Key>%s</Key><Size>6</Size></Contents><Contents><Key>%s</Key><Size>6</Size></Contents></R>", mine, other)
			return
		}
		fmt.Fprint(w, "copie!")
	}))
	defer fake.Close()
	c.expect(t, "PUT", "/api/backup/auto", autoBody(1, `,"passphrase":"une phrase secrète","s3Secret":"x","s3":{"enabled":true,"endpoint":"`+fake.URL+`","bucket":"b","accessKey":"AK"}`), 200, "")
	list := c.list(t, "/api/backup/files")
	if !strings.Contains(list, mine) || strings.Contains(list, other) || !strings.Contains(list, `"size":6`) {
		t.Fatal(list)
	}
	const path = "/api/backup/files/download"
	ask := func(name, password string) string {
		return fmt.Sprintf(`{"destination":"s3","name":%q,"password":%q}`, name, password)
	}
	c.expect(t, "POST", path, ask(mine, "faux"), 401, "invalid_credentials")
	for _, name := range []string{other, "../" + mine, "", mine + ".tmp"} {
		c.expect(t, "POST", path, ask(name, accountPassword), 404, "not_found")
	}
	rec := c.post(path, "application/json", strings.NewReader(ask(mine, accountPassword)))
	if rec.Code != 200 || rec.Body.String() != "copie!" || !strings.Contains(rec.Header().Get("Content-Disposition"), mine) {
		t.Fatal(rec.Code, rec.Body)
	}
	fake.Close()
	if list := c.list(t, "/api/backup/files"); !strings.Contains(list, "backup_unreachable") {
		t.Error(list)
	}
}
