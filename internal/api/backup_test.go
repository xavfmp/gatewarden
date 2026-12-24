package api

import (
	"bytes"
	"io"
	"log"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/backup"
	"gatewarden/internal/store"
)

const (
	backupPhrase = "une phrase secrète"
	backupBody   = `{"password":"un mot de passe long","passphrase":"une phrase secrète"}`
)

// backupServer est un client connecté dont le routeur connaît son dossier de
// données et compte les redémarrages demandés.
func backupServer(t *testing.T, signIn bool) (*client, string, *int) {
	t.Helper()
	c, _, s, now := server(t)
	dir, restarts := t.TempDir(), 0
	c.h = NewRouter(s, RouterConfig{SetupToken: "jeton", Now: func() time.Time { return *now },
		DataDir: dir, Restart: func() { restarts++ }})
	if signIn {
		c.expect(t, "POST", "/api/setup", setupBody, 201, "")
		c.expect(t, "POST", "/api/login", loginBody, 200, "")
	}
	return c, dir, &restarts
}

// post envoie une requête connectée et renvoie la réponse brute.
func (c *client) post(path, contentType string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, body)
	req.RemoteAddr = c.remote
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-CSRF-Token", c.csrf)
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	return rec
}

// form fabrique l'envoi d'une sauvegarde ; fields va par paires nom, valeur.
func form(file []byte, fields ...string) (string, *bytes.Buffer) {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for i := 0; i < len(fields); i += 2 {
		w.WriteField(fields[i], fields[i+1])
	}
	part, _ := w.CreateFormFile("file", "x.age")
	part.Write(file)
	w.Close()
	return w.FormDataContentType(), &body
}

// TestBackupAPI : qui peut sauvegarder, et ce que contient le fichier.
func TestBackupAPI(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	c, dir, _ := backupServer(t, true)
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, "")
	csrf := c.csrf
	c.csrf = ""
	c.expect(t, "POST", "/api/backup", backupBody, 403, "csrf")
	c.csrf = csrf
	c.expect(t, "POST", "/api/backup", strings.Replace(backupBody, "un mot", "pas un mot", 1), 401, "invalid_credentials")
	c.expect(t, "POST", "/api/backup", strings.Replace(backupBody, "une phrase secrète", "courte", 1), 422, "weak_passphrase")

	rec := c.post("/api/backup", "application/json", strings.NewReader(backupBody))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/octet-stream" ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="gatewarden-2027-01-15-0800.age"` {
		t.Fatal(rec.Code, rec.Header())
	}
	to := t.TempDir()
	if _, err := backup.Extract(rec.Body, backupPhrase, to); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(to, "gatewarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if hosts, err := db.ListHosts(t.Context()); err != nil || len(hosts) != 1 {
		t.Fatal(hosts, err)
	}
	if got := c.list(t, "/api/audit"); !strings.Contains(got, "backup.create") || strings.Contains(got, "phrase") {
		t.Fatal(got)
	}
	if strings.Contains(logs.String(), backupPhrase) {
		t.Fatal(logs.String())
	}
	if left, _ := os.ReadDir(backup.TempDir(dir)); len(left) != 0 {
		t.Fatal("fichiers temporaires", left)
	}
	c.cookie = nil
	c.expect(t, "POST", "/api/backup", backupBody, 401, "unauthorized")
}

// TestBackupPasswordThrottled : une session volée ne permet pas de deviner le mot
// de passe.
func TestBackupPasswordThrottled(t *testing.T) {
	c, _, _ := backupServer(t, true)
	wrong := strings.Replace(backupBody, "un mot", "pas un mot", 1)
	for range 5 {
		c.expect(t, "POST", "/api/backup", wrong, 401, "invalid_credentials")
	}
	c.expect(t, "POST", "/api/backup", backupBody, 429, "throttled")
}

// TestRestoreAPI : chaque refus a son code et ne redémarre rien ; un succès est
// prêt à être mis en place.
func TestRestoreAPI(t *testing.T) {
	c, dir, restarts := backupServer(t, true)
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, "")
	file := c.post("/api/backup", "application/json", strings.NewReader(backupBody)).Body.Bytes()
	const password = "un mot de passe long"
	defer func(n int64) { maxBackup = n }(maxBackup)
	maxBackup = int64(len(file)) + 1000
	for name, try := range map[string]struct {
		file   []byte
		fields []string
		status int
		code   string
	}{
		"mauvais mot de passe": {file, []string{"password", "faux", "passphrase", backupPhrase}, 401, "invalid_credentials"},
		"mauvaise phrase":      {file, []string{"password", password, "passphrase", "autre"}, 422, "backup_passphrase"},
		"sans phrase":          {file, []string{"password", password}, 422, "backup_passphrase"},
		"abîmée":               {file[:len(file)-50], []string{"password", password, "passphrase", backupPhrase}, 422, "backup_invalid"},
		"trop grosse":          {make([]byte, len(file)+5000), []string{"password", password, "passphrase", backupPhrase}, 413, "backup_too_large"},
	} {
		kind, body := form(try.file, try.fields...)
		if rec := c.post("/api/restore", kind, body); rec.Code != try.status || !strings.Contains(rec.Body.String(), `"`+try.code+`"`) {
			t.Errorf("%s : %d %s", name, rec.Code, rec.Body)
		}
	}
	c.expect(t, "POST", "/api/restore", "{}", 415, "bad_request")
	if _, err := os.Stat(filepath.Join(dir, "restore")); err == nil || *restarts != 0 {
		t.Fatal("restauration préparée", *restarts)
	}
	kind, body := form(file, "password", password, "passphrase", backupPhrase)
	if rec := c.post("/api/restore", kind, body); rec.Code != 202 || *restarts != 1 {
		t.Fatal(rec.Code, rec.Body, *restarts)
	}
	if done, err := backup.Apply(dir); !done || err != nil {
		t.Fatal(done, err)
	}
	// Une seconde demande, avant le redémarrage, n'écrase rien.
	c.expect(t, "POST", "/api/backup", backupBody, 409, "backup_busy")
	c.csrf = ""
	kind, body = form(file, "password", password, "passphrase", backupPhrase)
	if rec := c.post("/api/restore", kind, body); rec.Code != 403 {
		t.Fatal(rec.Code)
	}
}

// TestSetupRestore : une machine neuve se restaure avec le jeton d'initialisation,
// et seulement tant qu'aucun compte n'existe.
func TestSetupRestore(t *testing.T) {
	old, _, _ := backupServer(t, true)
	file := old.post("/api/backup", "application/json", strings.NewReader(backupBody)).Body.Bytes()
	c, dir, restarts := backupServer(t, false)
	try := func(token string, status int, code string) {
		t.Helper()
		kind, body := form(file, "token", token, "passphrase", backupPhrase)
		if rec := c.post("/api/setup/restore", kind, body); rec.Code != status || !strings.Contains(rec.Body.String(), code) {
			t.Fatal(rec.Code, rec.Body)
		}
	}
	try("faux", 403, "bad_token")
	c.remote = "8.8.8.8:1"
	try("jeton", 403, "not_local")
	c.remote = "127.0.0.1:1"
	try("jeton", 202, "ok")
	if done, err := backup.Apply(dir); !done || err != nil || *restarts != 1 {
		t.Fatal(done, err, *restarts)
	}
	db, err := store.Open(filepath.Join(dir, "gatewarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if entries, _ := db.ListAudit(t.Context(), 1); len(entries) != 1 || entries[0].Action != "backup.restore" || entries[0].User != "initialisation" {
		t.Fatal(entries)
	}

	c, _, restarts = backupServer(t, false)
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	try("jeton", 409, "setup_done")
	if *restarts != 0 {
		t.Fatal("redémarré")
	}
}
