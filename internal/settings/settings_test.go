package settings

import (
	"reflect"
	"testing"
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
	want := Settings{DataDir: "/data", AdminAddr: ":81", CaddyBin: "/usr/bin/caddy", CaddySocket: "/run/gatewarden/caddy.sock"}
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
