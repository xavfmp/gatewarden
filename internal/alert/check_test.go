package alert

import (
	"slices"
	"strings"
	"testing"

	"gatewarden/internal/store"
)

// TestCheck : chaque saisie refusée est désignée ; un canal éteint n'est pas vérifié.
func TestCheck(t *testing.T) {
	good := func() store.AlertSettings {
		return store.AlertSettings{Lang: "fr", Zone: "Europe/Paris", WAFThreshold: 100,
			Email:   store.AlertEmail{Enabled: true, Host: "smtp.a.fr", Port: 465, Security: "tls", Username: "u", From: "gw@a.fr", To: []string{"x@b.fr"}},
			Ntfy:    store.AlertNtfy{Enabled: true, Server: "https://ntfy.sh", Topic: "gw-1"},
			Webhook: store.AlertCall{Enabled: true}, Heartbeat: store.AlertCall{Enabled: true},
			Secrets: store.AlertSecrets{Password: "p", WebhookURL: "http://n8n:5678/webhook/x?y=1", HeartbeatURL: "https://hc.a.fr/x"}}
	}
	if errs := Check(good()); errs != nil {
		t.Fatal(errs)
	}
	long := strings.Repeat("a", 3000)
	for want, fn := range map[string]func(*store.AlertSettings){
		"lang:invalid":                         func(a *store.AlertSettings) { a.Lang = "de" },
		"zone:invalid":                         func(a *store.AlertSettings) { a.Zone = "Local" },
		"off:invalid":                          func(a *store.AlertSettings) { a.Off = []string{"x"} },
		"wafThreshold:invalid_threshold":       func(a *store.AlertSettings) { a.WAFThreshold = 0 },
		"email.host:invalid_target":            func(a *store.AlertSettings) { a.Email.Host = "a b" },
		"email.port:invalid_port":              func(a *store.AlertSettings) { a.Email.Port = 70000 },
		"email.security:invalid":               func(a *store.AlertSettings) { a.Email.Security = "ssl" },
		"email.security:clear_password":        func(a *store.AlertSettings) { a.Email.Security = "none" },
		"email.password:required":              func(a *store.AlertSettings) { a.Secrets.Password = "" },
		"email.from:invalid_email":             func(a *store.AlertSettings) { a.Email.From = "a@b.fr\r\nBcc: c@d.fr" },
		"email.to:invalid_email":               func(a *store.AlertSettings) { a.Email.To = []string{"Moi <a@b.fr>"} },
		"email.to:required":                    func(a *store.AlertSettings) { a.Email.To = nil },
		"ntfy.server:invalid_call_url":         func(a *store.AlertSettings) { a.Ntfy.Server = "https://ntfy.sh/sujet" },
		"ntfy.topic:invalid_topic":             func(a *store.AlertSettings) { a.Ntfy.Topic = "a/b" },
		"ntfy.token:invalid_header":            func(a *store.AlertSettings) { a.Secrets.Token = "a\r\nb" },
		"webhook.url:invalid_call_url":         func(a *store.AlertSettings) { a.Secrets.WebhookURL = "file:///etc/passwd" },
		"webhook.url:required":                 func(a *store.AlertSettings) { a.Secrets.WebhookURL = "" },
		"webhook.authorization:invalid_header": func(a *store.AlertSettings) { a.Secrets.Authorization = "é" },
		"heartbeat.url:invalid_call_url":       func(a *store.AlertSettings) { a.Secrets.HeartbeatURL = "https://a.fr/" + long },
	} {
		a := good()
		fn(&a)
		var got []string
		for _, e := range Check(a) {
			got = append(got, e.Field+":"+e.Code)
		}
		if !slices.Equal(got, []string{want}) {
			t.Errorf("%v, attendu %s", got, want)
		}
	}
	if errs := Check(store.AlertSettings{Lang: "en", Zone: "UTC", WAFThreshold: 1}); errs != nil {
		t.Fatal(errs)
	}
}
