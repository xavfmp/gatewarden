package settings

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// env construit une fonction de lecture d'environnement à partir d'une table.
func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// TestLoadDefaults : sans variable, les réglages par défaut s'appliquent.
func TestLoadDefaults(t *testing.T) {
	got, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := Settings{DataDir: "/data", AdminAddr: ":81", CaddyBin: "/usr/bin/caddy", CaddySocket: "/run/gatewarden/caddy.sock", AccessLog: "/var/log/gatewarden/access.log", AlertMinute: time.Minute}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// TestLoadRejectsBadACMEURL : seule une URL https est acceptée pour l'ACME.
func TestLoadRejectsBadACMEURL(t *testing.T) {
	for _, u := range []string{"ftp://x", "http://ca.example/dir", "pas une url"} {
		if _, err := Load(env(map[string]string{"GATEWARDEN_ACME_CA": u})); err == nil {
			t.Errorf("%q accepté", u)
		}
	}
}

// TestStreamPorts : une plage courte, hors des ports de Gatewarden ; vide :
// streams désactivés.
func TestStreamPorts(t *testing.T) {
	for in, want := range map[string]PortRange{
		"": {}, "20000-20019": {20000, 20019}, " 5432 ": {5432, 5432}, "20000-20099": {20000, 20099},
	} {
		got, err := Load(env(map[string]string{"GATEWARDEN_STREAM_PORTS": in}))
		if err != nil || got.StreamPorts != want {
			t.Errorf("%q : %+v %v", in, got.StreamPorts, err)
		}
	}
	for _, in := range []string{"x", "1-", "-5", "0-5", "20-10", "65530-65536", "20000-20100", "70-80", "82-442", "443", "81", "5000,5001", "+5000"} {
		if _, err := Load(env(map[string]string{"GATEWARDEN_STREAM_PORTS": in})); err == nil {
			t.Errorf("%q accepté", in)
		}
	}
	if _, err := Load(env(map[string]string{"GATEWARDEN_STREAM_PORTS": "9000", "GATEWARDEN_ADMIN_ADDR": "127.0.0.1:9000"})); err == nil {
		t.Error("port de l'interface accepté")
	}
	r := PortRange{10, 12}
	if !r.Open() || !r.Contains(10) || !r.Contains(12) || r.Contains(13) || (PortRange{}).Open() || (PortRange{}).Contains(0) {
		t.Error("Contains ou Open")
	}
}

// TestCrowdSec : l'adresse et la clé vont ensemble, et une erreur ne cite pas la clé.
func TestCrowdSec(t *testing.T) {
	const key = "0123456789abcdef"
	got, err := Load(env(map[string]string{"GATEWARDEN_CROWDSEC_URL": "http://crowdsec:8080", "GATEWARDEN_CROWDSEC_KEY": key}))
	if err != nil || got.CrowdSecURL != "http://crowdsec:8080" || got.CrowdSecKey != key {
		t.Fatalf("%+v %v", got, err)
	}
	for _, c := range [][2]string{
		{"http://crowdsec:8080", ""}, {"", key}, {"crowdsec:8080", key}, {"ftp://crowdsec", key}, {"http://a:b@crowdsec", key},
		{"http://{env.X}", key}, {"http://crowdsec:8080", "trop-court"}, {"http://crowdsec:8080", "{env.SECRET}0123456789"},
	} {
		_, err := Load(env(map[string]string{"GATEWARDEN_CROWDSEC_URL": c[0], "GATEWARDEN_CROWDSEC_KEY": c[1]}))
		if err == nil || (c[1] != "" && strings.Contains(err.Error(), c[1])) {
			t.Errorf("%q : %v", c, err)
		}
	}
}

// TestWireGuardPort : vide par défaut ; ni HTTP/3, ni un port de stream.
func TestWireGuardPort(t *testing.T) {
	for in, want := range map[string]int{"": 0, " 51820 ": 51820, "0": -1, "443": -1, "65536": -1, "x": -1, "20005": -1, "1-2": -1} {
		s, err := Load(env(map[string]string{"GATEWARDEN_WIREGUARD_PORT": in, "GATEWARDEN_STREAM_PORTS": "20000-20009"}))
		if want < 0 && err == nil || want >= 0 && (err != nil || s.WireGuardPort != want) {
			t.Errorf("%q : %d %v", in, s.WireGuardPort, err)
		}
	}
}

// TestAlertMinute : raccourcie pour les essais, sans jamais tourner à vide.
func TestAlertMinute(t *testing.T) {
	for in, want := range map[string]time.Duration{"1s": time.Second, "0s": 0, "2h": 0, "x": 0} {
		s, err := Load(env(map[string]string{"GATEWARDEN_ALERT_MINUTE": in}))
		if s.AlertMinute != want || (err == nil) != (want != 0) {
			t.Errorf("%q : %v %v", in, s.AlertMinute, err)
		}
	}
}
