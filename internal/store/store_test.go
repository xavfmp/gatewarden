package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"testing/fstest"

	"gatewarden/internal/host"
)

// open ouvre une base et la ferme en fin de test.
func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// version lit la version du schéma.
func version(t *testing.T, s *Store) (v int) {
	t.Helper()
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestOpenCreatesSchema : une base neuve reçoit le schéma courant.
func TestOpenCreatesSchema(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	if v := version(t, s); v != 13 {
		t.Fatalf("version %d", v)
	}
	for _, table := range []string{"hosts", "host_domains", "users", "sessions", "audit", "dns_accounts", "streams", "certificates",
		"members", "member_passkeys", "member_invites", "member_sessions", "member_sites", "portal_settings", "log_settings", "alert_settings", "alerts", "auto_backup", "backup_state", "second_factor", "recovery_codes", "admin_settings"} {
		if _, err := s.db.Exec("SELECT * FROM " + table); err != nil {
			t.Error(err)
		}
	}
}

// TestReopenKeepsData : rouvrir ne perd rien et ne sauvegarde pas inutilement.
func TestReopenKeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	s := open(t, path)
	err := s.Tx(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO users(email,password_hash) VALUES('a@b.fr','x')")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, path)
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM users").Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d comptes, %v", n, err)
	}
	if m, _ := filepath.Glob(path + "*.bak"); len(m) != 0 {
		t.Fatalf("sauvegarde inattendue : %v", m)
	}
}

// migrations construit un jeu de migrations de test.
func migrations(files ...string) fstest.MapFS {
	m := fstest.MapFS{}
	for i, sqlText := range files {
		m[[]string{"0001_a.sql", "0002_b.sql"}[i]] = &fstest.MapFile{Data: []byte(sqlText)}
	}
	return m
}

// TestMigrationBacksUpFirst : avant de migrer une base existante, elle est copiée.
func TestMigrationBacksUpFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	s, err := openWith(path, migrations("CREATE TABLE a(x)"))
	if err != nil {
		t.Fatal(err)
	}
	s.db.Exec("INSERT INTO a VALUES(42)")
	s.Close()
	s, err = openWith(path, migrations("CREATE TABLE a(x)", "DELETE FROM a"))
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	bak, err := sql.Open("sqlite", path+".v1.bak")
	if err != nil {
		t.Fatal(err)
	}
	defer bak.Close()
	var x int
	if err := bak.QueryRow("SELECT x FROM a").Scan(&x); err != nil || x != 42 {
		t.Fatalf("sauvegarde : %d, %v", x, err)
	}
}

// TestRefusesNewerSchema : une base plus récente que le programme n'est pas touchée.
func TestRefusesNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	before, _ := os.ReadFile(path)
	if s, err := Open(path); err == nil {
		s.Close()
		t.Fatal("base plus récente acceptée")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("la base a été modifiée")
	}
}

// TestFailedMigrationLeavesVersion : une migration fautive est annulée en entier.
func TestFailedMigrationLeavesVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	s, err := openWith(path, migrations("CREATE TABLE a(x)"))
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := openWith(path, migrations("CREATE TABLE a(x)", "CREATE TABLE b(y); PAS DU SQL")); err == nil {
		t.Fatal("migration fautive acceptée")
	}
	s, err = openWith(path, migrations("CREATE TABLE a(x)"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.db.Exec("SELECT * FROM b"); err == nil || version(t, s) != 1 {
		t.Fatal("la migration n'a pas été annulée")
	}
}

// TestMigrateFrom1A : une base de la version précédente garde ses hôtes et leurs
// domaines, et elle est copiée avant.
func TestMigrateFrom1A(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	first, err := os.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	old, err := openWith(path, fstest.MapFS{"0001_init.sql": {Data: first}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = old.db.Exec(`INSERT INTO hosts (scheme,target_host,target_port,tls,force_https,hsts,http3,skip_target_verify,enabled)
		VALUES ('http','app',80,'acme',0,0,0,0,1); INSERT INTO host_domains VALUES ('a.fr',1,0)`)
	if err != nil {
		t.Fatal(err)
	}
	old.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	hosts, err := s.ListHosts(t.Context())
	if err != nil || len(hosts) != 1 || len(hosts[0].Domains) != 1 || hosts[0].DNSAccountID != nil {
		t.Fatal(hosts, err)
	}
	if _, err := os.Stat(path + ".v1.bak"); err != nil {
		t.Fatal(err)
	}
}

// TestMigrateFrom1B : les hôtes d'une base 1B restent des hôtes proxy, avec leurs
// domaines et leur compte DNS, et la base est copiée avant.
func TestMigrateFrom1B(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	scripts := fstest.MapFS{}
	for _, name := range []string{"0001_init.sql", "0002_dns.sql"} {
		data, err := os.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		scripts[name] = &fstest.MapFile{Data: data}
	}
	old, err := openWith(path, scripts)
	if err != nil {
		t.Fatal(err)
	}
	_, err = old.db.Exec(`INSERT INTO dns_accounts (name,provider,settings) VALUES ('ovh','ovh','{}');
		INSERT INTO hosts (scheme,target_host,target_port,tls,force_https,hsts,http3,skip_target_verify,enabled,dns_account_id)
		VALUES ('http','app',80,'acme',0,0,0,0,1,1); INSERT INTO host_domains VALUES ('a.fr',1,0), ('*.a.fr',1,1)`)
	if err != nil {
		t.Fatal(err)
	}
	old.Close()
	s := open(t, path)
	hosts, err := s.ListHosts(t.Context())
	if err != nil || len(hosts) != 1 {
		t.Fatal(hosts, err)
	}
	h := hosts[0]
	if h.Kind != host.KindProxy || len(h.Domains) != 2 || h.TargetHost != "app" || h.DNSAccountID == nil || *h.DNSAccountID != 1 {
		t.Fatalf("%+v", h)
	}
	if _, err := os.Stat(path + ".v2.bak"); err != nil {
		t.Fatal(err)
	}
}

// openVersion crée une base à la version n du schéma et y exécute script.
func openVersion(t *testing.T, path string, n int, script string) {
	t.Helper()
	names, err := filepath.Glob("migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	scripts := fstest.MapFS{}
	for _, name := range names[:n] {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		scripts[filepath.Base(name)] = &fstest.MapFile{Data: data}
	}
	old, err := openWith(path, scripts)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if _, err := old.db.Exec(script); err != nil {
		t.Fatal(err)
	}
}

// oldHost est un hôte tel que l'écrivaient les versions 0.1 et 0.2.
const oldHost = `INSERT INTO hosts (scheme,target_host,target_port,tls,force_https,hsts,http3,skip_target_verify,enabled)
	VALUES ('http','app',80,'acme',0,1,0,0,1); INSERT INTO host_domains VALUES ('a.fr',1,0);`

// TestMigrateSecurity : les hôtes d'une base 0.1.0 (version 5) gardent leurs
// réglages, sans aucune protection activée.
func TestMigrateSecurity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	openVersion(t, path, 5, oldHost)
	s := open(t, path)
	hosts, err := s.ListHosts(t.Context())
	if err != nil || len(hosts) != 1 {
		t.Fatal(hosts, err)
	}
	if h := hosts[0]; !h.HSTS || h.TargetHost != "app" || !reflect.DeepEqual(h.Security, host.DefaultSecurity()) {
		t.Fatalf("%+v", h)
	}
	if _, err := os.Stat(path + ".v5.bak"); err != nil {
		t.Fatal(err)
	}
}

// TestMigratePortal : les hôtes d'une base 0.2.0 (version 6) restent publics et
// gardent leur protection.
func TestMigratePortal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	openVersion(t, path, 6, oldHost+"UPDATE hosts SET waf='block', crowdsec=1;")
	s := open(t, path)
	hosts, err := s.ListHosts(t.Context())
	if err != nil || len(hosts) != 1 {
		t.Fatal(hosts, err)
	}
	if h := hosts[0]; h.WAF != host.WAFBlock || !h.CrowdSec || !reflect.DeepEqual(h.Protection, host.DefaultProtection()) {
		t.Fatalf("%+v", h)
	}
	if _, err := os.Stat(path + ".v6.bak"); err != nil {
		t.Fatal(err)
	}
}

// TestMigrateLogs : les hôtes d'une base 0.3.0 (version 7) sont journalisés, et
// rien d'autre ne change.
func TestMigrateLogs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	openVersion(t, path, 7, oldHost+"UPDATE hosts SET waf='block', access='members', force_https=1;")
	s := open(t, path)
	hosts, err := s.ListHosts(t.Context())
	if err != nil || len(hosts) != 1 {
		t.Fatal(hosts, err)
	}
	if h := hosts[0]; h.Log != host.LogFull || h.WAF != host.WAFBlock || h.Access != host.AccessMembers || !h.HSTS || h.Version != 1 {
		t.Fatalf("%+v", h)
	}
	if got, err := s.LogSettings(t.Context()); err != nil || got != (LogSettings{Days: 30, SizeMiB: 500, Version: 1}) {
		t.Fatal(got, err)
	}
	if _, err := os.Stat(path + ".v7.bak"); err != nil {
		t.Fatal(err)
	}
}

// TestLogSettings : enregistrés, sans écraser un changement plus récent.
func TestLogSettings(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	want := LogSettings{Days: 7, SizeMiB: 100, MaskIP: true, Version: 1}
	save := func(l LogSettings) error {
		return s.Tx(t.Context(), func(tx *sql.Tx) error { return SaveLogSettings(tx, l) })
	}
	if err := save(want); err != nil {
		t.Fatal(err)
	}
	want.Version = 2
	if got, err := s.LogSettings(t.Context()); err != nil || got != want {
		t.Fatal(got, err)
	}
	want.Version = 1
	if err := save(want); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	for _, bad := range []LogSettings{{Days: 0, SizeMiB: 500}, {Days: 396, SizeMiB: 500}, {Days: 30, SizeMiB: 49}, {Days: 30, SizeMiB: 100001}} {
		if len(bad.Validate()) != 1 {
			t.Error(bad)
		}
	}
	if len(want.Validate()) != 0 {
		t.Error("refusé")
	}
}
