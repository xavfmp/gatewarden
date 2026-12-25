package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"gatewarden/internal/certs/certstest"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

const phrase = "une phrase secrète"

var moment = time.Unix(1_800_000_000, 0)

// put écrit un fichier et ses dossiers.
func put(t *testing.T, content string, path ...string) {
	t.Helper()
	name := filepath.Join(path...)
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// read lit un fichier, "" s'il n'existe pas.
func read(path ...string) string {
	data, _ := os.ReadFile(filepath.Join(path...))
	return string(data)
}

// openDB ouvre la base du dossier dir.
func openDB(t *testing.T, dir string) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(dir, "gatewarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// instance prépare un dossier de données : un compte, un hôte et son certificat.
func instance(t *testing.T, domain string) (string, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	s := openDB(t, dir)
	err := s.Tx(t.Context(), func(tx *sql.Tx) error {
		if err := store.CreateFirstUser(tx, "a@b.fr", "empreinte"); err != nil {
			return err
		}
		if err := store.CreateSession(tx, "jeton", 1, "c", moment, moment.Add(time.Hour)); err != nil {
			return err
		}
		return store.CreateHost(tx, &host.Host{Kind: host.KindProxy, Domains: []string{domain}, Scheme: "http",
			TargetHost: "app", TargetPort: 80, TLS: host.TLSInternal, Enabled: true})
	})
	if err != nil {
		t.Fatal(err)
	}
	cert, key := certstest.Simple(t, moment, domain)
	put(t, cert, dir, "caddy/certificates/local", domain, domain+".crt")
	put(t, key, dir, "caddy/certificates/local", domain, domain+".key")
	put(t, "{}", dir, "caddy/acme/ca/users/u/u.json")
	put(t, "x", dir, "caddy/locks/verrou.lock")
	put(t, "x", dir, "caddy/last_clean.json")
	put(t, "x", dir, "caddy/instance.uuid")
	return dir, s
}

// domains renvoie les noms des hôtes de la base de dir.
func domains(t *testing.T, dir string) string {
	t.Helper()
	s := openDB(t, dir)
	defer s.Close()
	hosts, err := s.ListHosts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, h := range hosts {
		out = append(out, h.Domains...)
	}
	return strings.Join(out, ",")
}

// write sauvegarde l'instance dir.
func write(t *testing.T, dir string, s *store.Store) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Write(t.Context(), &out, s, dir, "0.1.0", phrase, moment); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// TestRoundTrip : ce qu'on extrait est ce qu'on a sauvegardé, sans les fichiers
// propres à la machine, et le fichier ne laisse rien lire.
func TestRoundTrip(t *testing.T) {
	dir, s := instance(t, "a.fr")
	file := write(t, dir, s)
	if bytes.Contains(file, []byte("a.fr")) || bytes.Contains(file, []byte("PRIVATE KEY")) {
		t.Fatal("contenu lisible")
	}
	to := t.TempDir()
	m, err := Extract(bytes.NewReader(file), phrase, to)
	if err != nil || m != (Manifest{Format: 1, Version: "0.1.0", CreatedAt: moment.Unix()}) {
		t.Fatal(m, err)
	}
	if got := domains(t, to); got != "a.fr" {
		t.Fatal(got)
	}
	for _, name := range []string{"caddy/certificates/local/a.fr/a.fr.crt", "caddy/certificates/local/a.fr/a.fr.key", "caddy/acme/ca/users/u/u.json"} {
		if got := read(to, name); got == "" || got != read(dir, name) {
			t.Errorf("%s : %q", name, got)
		}
	}
	for _, name := range []string{"caddy/locks", "caddy/last_clean.json", "caddy/instance.uuid"} {
		if _, err := os.Stat(filepath.Join(to, name)); err == nil {
			t.Errorf("%s sauvegardé", name)
		}
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "tmp")); len(left) > 0 {
		t.Error("fichiers temporaires oubliés", left)
	}
	db := openDB(t, to)
	if _, err := db.Session(t.Context(), "jeton", moment); err != store.ErrNotFound {
		t.Error("session sauvegardée", err)
	}
}

// entry est une entrée d'archive de test.
type entry struct {
	name, content string
	kind          byte
}

// archive fabrique un fichier chiffré contenant entries.
func archive(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var out bytes.Buffer
	to, err := age.NewScryptRecipient(phrase)
	if err != nil {
		t.Fatal(err)
	}
	to.SetWorkFactor(10)
	enc, err := age.Encrypt(&out, to)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(enc)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.kind, Mode: 0o600, Size: int64(len(e.content))}
		if e.kind == tar.TypeSymlink {
			h.Linkname, h.Size = "/etc", 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			io.WriteString(tw, e.content)
		}
	}
	tw.Close()
	gz.Close()
	enc.Close()
	return out.Bytes()
}

// TestExtractRefuses : chaque fichier fautif a son erreur, et rien ne sort du
// dossier d'extraction.
func TestExtractRefuses(t *testing.T) {
	dir, s := instance(t, "a.fr")
	good := write(t, dir, s)
	defer func(n int64) { maxExtracted = n }(maxExtracted)
	maxExtracted = 1 << 20
	manifest := entry{"manifest.json", `{"format":1}`, tar.TypeReg}
	db := entry{"gatewarden.db", "x", tar.TypeReg}
	for name, try := range map[string]struct {
		file   []byte
		phrase string
		want   error
	}{
		"mauvaise phrase":    {good, "une autre phrase", ErrPassphrase},
		"texte":              {[]byte("bonjour"), phrase, ErrInvalid},
		"vide":               {nil, phrase, ErrInvalid},
		"tronqué":            {good[:len(good)-100], phrase, ErrInvalid},
		"sans base":          {archive(t, manifest), phrase, ErrInvalid},
		"sans manifeste":     {archive(t, db), phrase, ErrInvalid},
		"format plus récent": {archive(t, entry{"manifest.json", `{"format":2}`, tar.TypeReg}, db), phrase, ErrTooNew},
		"remonte":            {archive(t, manifest, db, entry{"caddy/../../x", "x", tar.TypeReg}), phrase, ErrInvalid},
		"absolu":             {archive(t, manifest, db, entry{"/x", "x", tar.TypeReg}), phrase, ErrInvalid},
		"inattendu":          {archive(t, manifest, db, entry{"autre", "x", tar.TypeReg}), phrase, ErrInvalid},
		"lien":               {archive(t, manifest, db, entry{"caddy/x", "", tar.TypeSymlink}), phrase, ErrInvalid},
		"doublon":            {archive(t, manifest, db, db), phrase, ErrInvalid},
		"trop gros":          {archive(t, manifest, db, entry{"caddy/x", strings.Repeat("x", 2<<20), tar.TypeReg}), phrase, ErrInvalid},
	} {
		parent := t.TempDir()
		to := filepath.Join(parent, "ici")
		os.Mkdir(to, 0o700)
		if _, err := Extract(bytes.NewReader(try.file), try.phrase, to); !errors.Is(err, try.want) {
			t.Errorf("%s : %v, attendu %v", name, err, try.want)
		}
		if left, _ := os.ReadDir(parent); len(left) != 1 {
			t.Errorf("%s : écrit hors du dossier : %v", name, left)
		}
	}
}

// TestCertificatePairs : un certificat et une clé dépareillés sont relus ; s'ils
// le restent, ils sont laissés de côté et Caddy en obtiendra d'autres.
func TestCertificatePairs(t *testing.T) {
	defer func(d time.Duration) { pairDelay = d }(pairDelay)
	pairDelay = 100 * time.Millisecond
	dir, s := instance(t, "a.fr")
	cert, key := certstest.Simple(t, moment, "a.fr")
	base := filepath.Join(dir, "caddy/certificates/local/a.fr/a.fr")
	put(t, cert, base+".crt") // renouvellement en cours : la clé suit
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(pairDelay / 2)
		os.WriteFile(base+".key", []byte(key), 0o600)
	}()
	to := t.TempDir()
	if _, err := Extract(bytes.NewReader(write(t, dir, s)), phrase, to); err != nil {
		t.Fatal(err)
	}
	<-done
	if read(to, "caddy/certificates/local/a.fr/a.fr.crt") != cert || read(to, "caddy/certificates/local/a.fr/a.fr.key") != key {
		t.Fatal("paire dépareillée")
	}
	_, other := certstest.Simple(t, moment, "a.fr")
	put(t, other, base+".key")
	to = t.TempDir()
	if _, err := Extract(bytes.NewReader(write(t, dir, s)), phrase, to); err != nil {
		t.Fatal(err)
	}
	if read(to, "caddy/certificates/local/a.fr/a.fr.crt") != "" || read(to, "caddy/certificates/local/a.fr/a.fr.key") != "" {
		t.Fatal("paire dépareillée sauvegardée")
	}
}

// tree liste les fichiers de dir et leur contenu, base exclue (comparée par ses hôtes).
func tree(t *testing.T, dir string) string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasPrefix(d.Name(), "gatewarden.db") {
			out[strings.TrimPrefix(path, dir)] = read(path)
		}
		return nil
	})
	data, _ := json.Marshal(out)
	return string(data)
}

// TestApplyResumes : interrompue après n'importe quel déplacement, la mise en
// place se termine au démarrage suivant, et l'ancien état est gardé entier.
func TestApplyResumes(t *testing.T) {
	from, s := instance(t, "nouveau.fr")
	file := write(t, from, s)
	defer func() { moved = func() {} }()
	interrupted := 0
	for stop := 1; ; stop++ {
		dir, s := instance(t, "ancien.fr")
		s.Close()
		put(t, "journal périmé", dir, "gatewarden.db-wal")
		put(t, "vieux", dir, "before-restore/reste")
		before := tree(t, filepath.Join(dir, "caddy"))
		if err := Stage(t.Context(), bytes.NewReader(file), phrase, dir, "a@b.fr", moment); err != nil {
			t.Fatal(err)
		}
		n, crashed := 0, false
		moved = func() {
			if n++; n == stop {
				panic("coupure")
			}
		}
		func() {
			defer func() { crashed = recover() != nil }()
			Apply(dir)
		}()
		moved = func() {}
		if crashed {
			interrupted++
			if done, err := Apply(dir); err != nil || !done {
				t.Fatal(stop, done, err)
			}
		}
		if read(dir, "gatewarden.db-wal") != "" {
			t.Fatalf("coupure %d : vieux journal laissé près de la nouvelle base", stop)
		}
		if got := domains(t, dir); got != "nouveau.fr" {
			t.Fatalf("coupure %d : %s", stop, got)
		}
		if read(dir, "caddy/certificates/local/nouveau.fr/nouveau.fr.crt") == "" || read(dir, "caddy/certificates/local/ancien.fr/ancien.fr.crt") != "" {
			t.Fatalf("coupure %d : certificats mélangés", stop)
		}
		old := filepath.Join(dir, "before-restore")
		if tree(t, filepath.Join(old, "caddy")) != before || read(old, "gatewarden.db-wal") != "journal périmé" || read(old, "reste") != "" {
			t.Fatalf("coupure %d : ancien état incomplet", stop)
		}
		os.Remove(filepath.Join(old, "gatewarden.db-wal")) // factice : SQLite le refuserait
		if got := domains(t, old); got != "ancien.fr" {
			t.Fatalf("coupure %d : ancienne base perdue : %q", stop, got)
		}
		if _, err := os.Stat(filepath.Join(dir, "restore")); err == nil {
			t.Fatalf("coupure %d : préparation oubliée", stop)
		}
		if again, err := Apply(dir); again || err != nil {
			t.Fatal("restauration rejouée", err)
		}
		if !crashed {
			break
		}
	}
	if interrupted < 5 {
		t.Fatalf("%d coupures seulement", interrupted)
	}
}

// TestApplyDropsUnfinished : une préparation inachevée ne change rien.
func TestApplyDropsUnfinished(t *testing.T) {
	dir, _ := instance(t, "a.fr")
	put(t, "x", dir, "restore/new/gatewarden.db")
	if done, err := Apply(dir); done || err != nil {
		t.Fatal(done, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "restore")); err == nil || domains(t, dir) != "a.fr" {
		t.Fatal("état modifié")
	}
}

// TestStageRefuses : un fichier bien formé mais inutilisable est refusé, et la
// préparation effacée.
func TestStageRefuses(t *testing.T) {
	manifest := entry{"manifest.json", `{"format":1}`, tar.TypeReg}
	make := func(script string) entry {
		path := filepath.Join(t.TempDir(), "x.db")
		s, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Tx(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec(script); return err }); err != nil {
			t.Fatal(err)
		}
		s.Close()
		return entry{"gatewarden.db", read(path), tar.TypeReg}
	}
	for name, try := range map[string]struct {
		db   entry
		want error
	}{
		"pas une base":       {entry{"gatewarden.db", strings.Repeat("x", 5000), tar.TypeReg}, ErrInvalid},
		"schéma plus récent": {make("PRAGMA user_version = 99"), ErrTooNew},
		"aucun compte":       {make("SELECT 1"), ErrInvalid},
	} {
		dir := t.TempDir()
		if err := Stage(t.Context(), bytes.NewReader(archive(t, manifest, try.db)), phrase, dir, "a@b.fr", moment); !errors.Is(err, try.want) {
			t.Errorf("%s : %v", name, err)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s : reste %v", name, left)
		}
	}
}

// TestStageMigratesAndAudits : une base plus ancienne est migrée avant la mise en
// place, et le journal dit qui a restauré.
func TestStageMigratesAndAudits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0001_init.sql", "0002_dns.sql"} { // version 1B
		if _, err := raw.Exec(read("../store/migrations", name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.Exec(`PRAGMA user_version = 2; INSERT INTO users(email,password_hash) VALUES('a@b.fr','x');
		INSERT INTO sessions(token_hash,user_id,csrf,expires_at) VALUES('jeton',1,'c',9999999999)`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	dir := t.TempDir()
	file := archive(t, entry{"manifest.json", `{"format":1,"version":"0.0.9"}`, tar.TypeReg}, entry{"gatewarden.db", read(path), tar.TypeReg})
	if err := Stage(t.Context(), bytes.NewReader(file), phrase, dir, "c@d.fr", moment); err != nil {
		t.Fatal(err)
	}
	if done, err := Apply(dir); !done || err != nil {
		t.Fatal(done, err)
	}
	s := openDB(t, dir)
	entries, err := s.ListAudit(t.Context(), 1)
	if err != nil || len(entries) != 1 || entries[0].Action != "backup.restore" || entries[0].User != "c@d.fr" {
		t.Fatal(entries, err)
	}
	if _, err := s.Session(t.Context(), "jeton", moment); err != store.ErrNotFound {
		t.Fatal("session restaurée", err)
	}
	if hosts, err := s.ListHosts(t.Context()); err != nil || len(hosts) != 0 {
		t.Fatal(hosts, err)
	}
}

// TestStageRenamesInstallation : la machine restaurée ne range pas ses copies sous le nom
// de celle d'où vient la sauvegarde, dont elle effacerait les anciennes.
func TestStageRenamesInstallation(t *testing.T) {
	from, s := instance(t, "a.fr")
	before, err := s.AutoBackup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := Stage(t.Context(), bytes.NewReader(write(t, from, s)), phrase, dir, "a@b.fr", moment); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(dir); err != nil {
		t.Fatal(err)
	}
	after, err := openDB(t, dir).AutoBackup(t.Context())
	if err != nil || len(after.Installation) != 8 || after.Installation == before.Installation {
		t.Fatal(before.Installation, after.Installation, err)
	}
}

// TestRestoreClosesSessions : une base glissée dans une archive avec ses sessions
// de membres et ses invitations n'ouvre rien une fois restaurée.
func TestRestoreClosesSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	source, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	source.Close()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO users(email,password_hash) VALUES('a@b.fr','x');
		INSERT INTO members(name,display_name,email,groups,source,handle,enabled) VALUES('alice','','','[]','local','h',1);
		INSERT INTO member_sessions(token_hash,member_id,passkey,created_at,last_seen,idle,expires_at,agent) VALUES('s',1,0,0,0,0,9999999999,'');
		INSERT INTO member_invites(token_hash,member_id,expires_at) VALUES('i',1,9999999999)`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	dir := t.TempDir()
	file := archive(t, entry{"manifest.json", `{"format":1,"version":"0.3.0"}`, tar.TypeReg}, entry{"gatewarden.db", read(path), tar.TypeReg})
	if err := Stage(t.Context(), bytes.NewReader(file), phrase, dir, "c@d.fr", moment); err != nil {
		t.Fatal(err)
	}
	if done, err := Apply(dir); !done || err != nil {
		t.Fatal(done, err)
	}
	raw, err = sql.Open("sqlite", filepath.Join(dir, "gatewarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var members, open int
	if err := raw.QueryRow("SELECT (SELECT count(*) FROM members), (SELECT count(*) FROM member_sessions)+(SELECT count(*) FROM member_invites)").Scan(&members, &open); err != nil || members != 1 || open != 0 {
		t.Fatal(members, open, err)
	}
}

// TestWriteRefusesOversize : une sauvegarde qu'on ne pourrait pas restaurer n'est
// pas annoncée comme bonne.
func TestWriteRefusesOversize(t *testing.T) {
	dir, s := instance(t, "a.fr")
	defer func(file, extracted int64) { MaxFile, maxExtracted = file, extracted }(MaxFile, maxExtracted)
	for _, limits := range [][2]int64{{500, 1 << 30}, {1 << 30, 5000}} {
		MaxFile, maxExtracted = limits[0], limits[1]
		if err := Write(t.Context(), io.Discard, s, dir, "0.1.0", phrase, moment); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%v : %v", limits, err)
		}
	}
}
