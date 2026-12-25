package geoip

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// zipped compresse text.
func zipped(text string) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.Write([]byte(text))
	z.Close()
	return b.Bytes()
}

// clean repart de la base livrée, avant et après un essai.
func clean(t *testing.T) {
	downloaded.Store(nil)
	t.Cleanup(func() { downloaded.Store(nil) })
}

// updater renvoie un Updater dont DB-IP est remplacé par reply, au 5 février 2099.
func updater(t *testing.T, dir string, reply http.HandlerFunc) (u *Updater, now *time.Time, asked *int) {
	t.Helper()
	clean(t)
	now, asked = new(time.Time), new(int)
	*now = time.Date(2099, 2, 5, 3, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*asked++
		if r.URL.Path != "/"+month(*now) {
			t.Errorf("demandé : %s", r.URL)
		}
		reply(w, r)
	}))
	t.Cleanup(server.Close)
	u = NewUpdater(dir)
	u.url, u.now, u.accept = server.URL+"/%MONTH%", func() time.Time { return *now }, func(db *DB) bool { return len(db.v4.starts) > 3 }
	return u, now, asked
}

// TestUpdate : rien sans l'avoir demandé ; puis une fois par mois, gardé au redémarrage.
func TestUpdate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "countries")
	u, now, asked := updater(t, dir, func(w http.ResponseWriter, _ *http.Request) { w.Write(zipped(sample)) })
	u.round(t.Context())
	if *asked != 0 || u.State().Enabled || u.State().Month != shipped().Month {
		t.Fatal("téléchargé sans accord", u.State())
	}
	if err := u.SetEnabled(true); err != nil || !u.State().Running {
		t.Fatal(err, u.State())
	}
	u.round(t.Context())
	if s := u.State(); *asked != 1 || s != (State{Enabled: true, Month: "2099-02", Tried: now.Unix()}) || Country("1.0.0.7") != "AU" || Country("8.8.8.8") != "" {
		t.Fatal(*asked, s)
	}
	*now = now.Add(20 * 24 * time.Hour) // toujours février
	u.round(t.Context())
	*now = now.Add(5 * 24 * time.Hour)
	u.round(t.Context())
	if *asked != 2 || u.State().Month != "2099-03" {
		t.Fatal(*asked, u.State())
	}
	// Redémarrage : la base et le réglage sont relus.
	downloaded.Store(nil)
	if s := NewUpdater(dir).State(); s.Month != "2099-03" || !s.Enabled {
		t.Fatal(s)
	}
	if err := u.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	*now = now.AddDate(0, 2, 0)
	u.round(t.Context())
	if *asked != 2 || u.State().Month != "2099-03" || u.State().Running {
		t.Fatal("désactivée, la base reçue doit rester", u.State())
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) > 0 {
		t.Error(left)
	}
}

// TestUpdateFailures : un échec garde la base en place, dit pourquoi et attend six heures.
func TestUpdateFailures(t *testing.T) {
	whole := zipped(sample)
	for name, c := range map[string]struct {
		reply http.HandlerFunc
		want  problem
	}{
		"panne": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }, unreachable},
		"déplacé": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "/ailleurs")
			w.WriteHeader(302)
		}, unreachable},
		"absent":    {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }, missing},
		"page web":  {func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("<html>")) }, unreadable},
		"abîmé":     {func(w http.ResponseWriter, _ *http.Request) { w.Write(whole[:len(whole)-9]) }, unreadable},
		"incomplet": {func(w http.ResponseWriter, _ *http.Request) { w.Write(zipped("1.0.0.0,1.0.0.1,FR\n")) }, unreadable},
		"coupé": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "999999")
			w.Write(whole[:20])
		}, unreachable},
	} {
		t.Run(name, func(t *testing.T) {
			u, now, asked := updater(t, t.TempDir(), c.reply)
			u.SetEnabled(true)
			u.round(t.Context())
			if s := u.State(); s.Problem != string(c.want) || s.Month != shipped().Month || s.Running || Country("193.0.6.139") != "NL" {
				t.Fatal(s)
			}
			*now = now.Add(5 * time.Hour)
			u.round(t.Context())
			if *asked != 1 {
				t.Fatal("nouvel essai trop tôt")
			}
			*now = now.Add(2 * time.Hour)
			u.round(t.Context())
			if *asked != 2 {
				t.Fatal("pas de nouvel essai")
			}
		})
	}
}

// TestUpdateNotYet : au début du mois, un fichier pas encore paru n'est pas une panne.
func TestUpdateNotYet(t *testing.T) {
	u, now, _ := updater(t, t.TempDir(), func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) })
	*now = time.Date(2099, 2, 1, 0, 5, 0, 0, time.UTC)
	u.SetEnabled(true)
	u.round(t.Context())
	if s := u.State(); s.Problem != "" || s.Tried == 0 {
		t.Fatal(s)
	}
}

// TestUpdateStop : l'arrêt de Gatewarden interrompt le téléchargement sans le compter.
func TestUpdateStop(t *testing.T) {
	started := make(chan struct{})
	u, _, _ := updater(t, t.TempDir(), func(w http.ResponseWriter, r *http.Request) { close(started); <-r.Context().Done() })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); u.Run(ctx) }()
	u.SetEnabled(true)
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("arrêt bloqué")
	}
	if s := u.State(); s.Tried != 0 || s.Problem != "" {
		t.Error(s)
	}
}

// TestUpdaterFiles : des fichiers abîmés ou plus vieux que la base livrée sont ignorés ;
// un dossier impossible à écrire est signalé.
func TestUpdaterFiles(t *testing.T) {
	clean(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, stateName), []byte("{"), 0o600)
	os.WriteFile(filepath.Join(dir, baseName), []byte("abîmé"), 0o600)
	if s := NewUpdater(dir).State(); s.Enabled || s.Month != shipped().Month {
		t.Error(s)
	}
	var old bytes.Buffer
	Build("2020-01", strings.NewReader(sample), &old)
	os.WriteFile(filepath.Join(dir, baseName), old.Bytes(), 0o600)
	if s := NewUpdater(dir).State(); s.Month != shipped().Month {
		t.Error(s)
	}
	file := filepath.Join(dir, "fichier")
	os.WriteFile(file, nil, 0o600)
	if u := NewUpdater(filepath.Join(file, "x")); u.SetEnabled(true) == nil || u.State().Enabled {
		t.Error("réglage perdu en silence")
	}
}

// TestRealDownload essaie le vrai fichier de DB-IP, avec REAL=1 seulement.
func TestRealDownload(t *testing.T) {
	if os.Getenv("REAL") == "" {
		t.Skip("réseau : REAL=1")
	}
	clean(t)
	old := *shipped()
	old.Month = "2020-01"
	downloaded.Store(&old)
	u := NewUpdater(t.TempDir())
	u.SetEnabled(true)
	start := time.Now()
	u.round(t.Context())
	if s := u.State(); s.Problem != "" || s.Month != month(time.Now()) || Country("8.8.8.8") != "US" {
		t.Fatal(s)
	}
	t.Log(u.State(), time.Since(start))
}
