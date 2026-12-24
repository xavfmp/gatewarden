package stream

import (
	"reflect"
	"strings"
	"testing"

	"gatewarden/internal/host"
	"gatewarden/internal/settings"
)

// TestStreamValidation : chaque saisie fautive donne le champ et le code attendus.
func TestStreamValidation(t *testing.T) {
	open := settings.PortRange{First: 20000, Last: 20009}
	valid := Stream{Name: " Base ", Protocol: "tcp", ListenPort: 20000, TargetHost: " db ", TargetPort: 5432, Enabled: true}
	for _, c := range []struct {
		name        string
		change      func(*Stream)
		field, code string
	}{
		{"défaut", func(*Stream) {}, "", ""},
		{"UDP", func(s *Stream) { s.Protocol = "udp" }, "", ""},
		{"IPv6", func(s *Stream) { s.TargetHost = "fd00::1" }, "", ""},
		{"inactif hors plage", func(s *Stream) { s.ListenPort, s.Enabled = 30000, false }, "", ""},
		{"sans nom", func(s *Stream) { s.Name = " " }, "name", "required"},
		{"nom trop long", func(s *Stream) { s.Name = strings.Repeat("x", 101) }, "name", "invalid"},
		{"protocole", func(s *Stream) { s.Protocol = "sctp" }, "protocol", "invalid"},
		{"hors plage", func(s *Stream) { s.ListenPort = 20010 }, "listenPort", "port_not_open"},
		{"port 0", func(s *Stream) { s.ListenPort, s.Enabled = 0, false }, "listenPort", "invalid_port"},
		{"port 65536", func(s *Stream) { s.ListenPort = 65536 }, "listenPort", "invalid_port"},
		{"cible vide", func(s *Stream) { s.TargetHost = "" }, "targetHost", "invalid_target"},
		{"cible à accolades", func(s *Stream) { s.TargetHost = "{env.X}" }, "targetHost", "invalid_target"},
		{"port cible", func(s *Stream) { s.TargetPort = 0 }, "targetPort", "invalid_port"},
	} {
		s := valid
		c.change(&s)
		s.Normalize()
		var want []host.FieldError
		if c.code != "" {
			want = []host.FieldError{{Field: c.field, Code: c.code}}
		}
		if got := s.Validate(open); !reflect.DeepEqual(got, want) {
			t.Errorf("%s : %v, attendu %v", c.name, got, want)
		}
	}
	valid.Normalize()
	if valid.Name != "Base" || valid.TargetHost != "db" {
		t.Errorf("%+v", valid)
	}
}

// TestDiff : seuls les champs modifiés.
func TestDiff(t *testing.T) {
	old := Stream{ID: 1, Name: "a", Protocol: "tcp", ListenPort: 1, TargetHost: "x", TargetPort: 2, Enabled: true, Version: 1}
	new := old
	new.ListenPort, new.Enabled, new.Version = 3, false, 2
	if got := Diff(old, new); got != "listenPort: 1 → 3; enabled: true → false" {
		t.Fatal(got)
	}
}
