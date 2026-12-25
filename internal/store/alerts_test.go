package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestMigrateAlerts : après la mise à jour, rien n'est envoyé nulle part.
func TestMigrateAlerts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	openVersion(t, path, 10, "")
	s := open(t, path)
	a, err := s.AlertSettings(t.Context())
	if err != nil || a.Email.Enabled || a.Ntfy.Enabled || a.Webhook.Enabled || a.Heartbeat.Enabled || a.WAFThreshold != 100 || a.Version != 1 ||
		a.Off == nil || a.IgnoredHosts == nil || a.Email.To == nil {
		t.Fatalf("%+v %v", a, err)
	}
}

// TestAlertSettings : les secrets sont gardés à part ; une version périmée est refusée.
func TestAlertSettings(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	a, _ := s.AlertSettings(t.Context())
	a.Lang, a.Zone, a.Off, a.IgnoredHosts = "en", "Europe/Paris", []string{"waf"}, []int64{3}
	a.Email = AlertEmail{Enabled: true, Host: "mail.fr", Port: 465, Security: "tls", Username: "u", From: "a@b.fr", To: []string{"c@d.fr"}}
	a.Secrets = AlertSecrets{Password: "secret"}
	save := func(a *AlertSettings) error {
		return write(s, func(tx *sql.Tx) error { return SaveAlertSettings(tx, a) })
	}
	stale := a
	if err := save(&a); err != nil {
		t.Fatal(err)
	}
	if got, err := s.AlertSettings(t.Context()); err != nil || !reflect.DeepEqual(got, a) || got.Version != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if err := save(&stale); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	var config string
	if s.db.QueryRow("SELECT config FROM alert_settings").Scan(&config); config == "" || strings.Contains(config, "secret") {
		t.Fatal(config)
	}
}

// TestAlerts : une alerte s'ouvre, est annoncée, se ferme ; l'historique est borné, sans
// jamais perdre une alerte ouverte. Une sauvegarde n'emporte pas celles en cours.
func TestAlerts(t *testing.T) {
	s, ctx, now := open(t, filepath.Join(t.TempDir(), "gw.db")), context.Background(), time.Unix(1_800_000_000, 0)
	a := &Alert{Problem: Problem{Kind: "target", Subject: "a.fr", Detail: "refused", Count: 2}, Since: now, Unstable: true}
	old := &Alert{Problem: Problem{Kind: "disk"}, Since: now.AddDate(0, 0, -100), Ended: now.AddDate(0, 0, -95)}
	forgotten := &Alert{Problem: Problem{Kind: "config"}, Since: now.AddDate(0, 0, -200)}
	if err := s.SaveAlerts(ctx, []*Alert{old, a, forgotten}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.AlertsTold(ctx, []int64{a.ID}, now); err != nil {
		t.Fatal(err)
	}
	a.Told = now
	open1, err := s.OpenAlerts(ctx)
	if err != nil || len(open1) != 2 || !reflect.DeepEqual(open1[1], *a) && !reflect.DeepEqual(open1[0], *a) {
		t.Fatalf("%+v %v", open1, err)
	}
	if h, err := s.AlertHistory(ctx, 10); err != nil || len(h) != 0 {
		t.Fatal(h, err)
	}
	copied := filepath.Join(t.TempDir(), "copie.db")
	a.Ended = now.Add(time.Minute)
	var many []*Alert
	for range 1100 {
		many = append(many, &Alert{Problem: Problem{Kind: "waf"}, Since: now, Ended: now})
	}
	if err := s.SaveAlerts(ctx, append(many, a), now); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, "alerts"); n != 1001 { // 1 000 closes, une ouverte
		t.Fatal(n)
	}
	if h, _ := s.AlertHistory(ctx, 5); len(h) != 5 || h[0].Subject != "a.fr" {
		t.Fatal(h)
	}
	if err := s.CopyTo(ctx, copied); err != nil {
		t.Fatal(err)
	}
	if o, _ := open(t, copied).OpenAlerts(ctx); len(o) != 0 {
		t.Fatal(o)
	}
}
