// Package stream décrit un port TCP ou UDP relayé vers une cible et vérifie sa
// saisie.
package stream

import (
	"fmt"
	"strings"

	"gatewarden/internal/host"
	"gatewarden/internal/settings"
)

// maxName borne le nom d'un stream.
const maxName = 100

// Stream relaie un port d'écoute vers une cible, sans regarder ce qui passe.
type Stream struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Protocol   string `json:"protocol"` // tcp ou udp
	ListenPort int    `json:"listenPort"`
	TargetHost string `json:"targetHost"`
	TargetPort int    `json:"targetPort"`
	Enabled    bool   `json:"enabled"`
	Version    int    `json:"version"` // refuse d'écraser une modification plus récente
	// ConnectorID désigne le connecteur par lequel joindre la cible (voir host.Host).
	ConnectorID *int64 `json:"connectorId"`
}

// Normalize retire les espaces autour de la saisie.
func (s *Stream) Normalize() {
	s.Name, s.TargetHost = strings.TrimSpace(s.Name), strings.TrimSpace(s.TargetHost)
}

// Validate renvoie les saisies refusées, au plus une par champ. ports est la
// plage que Docker publie : ailleurs, un stream actif serait injoignable. Un
// stream inactif n'y est pas tenu, pour qu'on puisse en désactiver un dont le
// port a été fermé.
func (s Stream) Validate(ports settings.PortRange) []host.FieldError {
	var errs []host.FieldError
	add := func(field, code string) { errs = append(errs, host.FieldError{Field: field, Code: code}) }
	if s.Name == "" {
		add("name", "required")
	} else if len(s.Name) > maxName {
		add("name", "invalid")
	}
	if s.Protocol != "tcp" && s.Protocol != "udp" {
		add("protocol", "invalid")
	}
	if s.ListenPort < 1 || s.ListenPort > 65535 {
		add("listenPort", "invalid_port")
	} else if s.Enabled && !ports.Contains(s.ListenPort) {
		add("listenPort", "port_not_open")
	}
	if !host.ValidTarget(s.TargetHost) {
		add("targetHost", "invalid_target")
	}
	if s.TargetPort < 1 || s.TargetPort > 65535 {
		add("targetPort", "invalid_port")
	}
	return errs
}

// Diff décrit ce qui change de old à new, pour le journal (voir host.Diff).
func Diff(old, new Stream) string {
	var out []string
	add := func(field string, before, after any) {
		if before != after {
			out = append(out, fmt.Sprintf("%s: %v → %v", field, before, after))
		}
	}
	add("name", old.Name, new.Name)
	add("protocol", old.Protocol, new.Protocol)
	add("listenPort", old.ListenPort, new.ListenPort)
	add("targetHost", old.TargetHost, new.TargetHost)
	add("targetPort", old.TargetPort, new.TargetPort)
	ref := func(id *int64) any {
		if id == nil {
			return "-"
		}
		return *id
	}
	add("connectorId", ref(old.ConnectorID), ref(new.ConnectorID))
	add("enabled", old.Enabled, new.Enabled)
	return strings.Join(out, "; ")
}
