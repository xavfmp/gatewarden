package logs

import "testing"

// TestCause : les messages de Go deviennent des codes ; aucun texte n'est gardé.
func TestCause(t *testing.T) {
	for message, want := range map[string]string{
		"dial tcp 172.18.0.3:8080: connect: connection refused":                            "refused",
		"dial tcp: lookup matomo on 127.0.0.11:53: no such host":                           "name",
		"dial tcp: lookup matomo on 127.0.0.11:53: read udp: i/o timeout":                  "name",
		"dial tcp 192.0.2.1:80: connect: no route to host":                                 "unreachable",
		"dial tcp 192.0.2.1:80: i/o timeout":                                               "timeout",
		"context deadline exceeded":                                                        "timeout",
		"tls: failed to verify certificate: x509: certificate signed by unknown authority": "certificate",
		"tls: first record does not look like a TLS handshake":                             "tls",
		"net/http: HTTP/1.x transport connection broken: malformed HTTP response \"x\"":    "protocol",
		"EOF": "closed",
		"read tcp 172.18.0.2:1->172.18.0.3:80: read: connection reset by peer": "closed",
		"token=SECRET": "other",
		"":             "",
	} {
		if got := causeOf(message, 502); got != want {
			t.Errorf("%q : %q, attendu %q", message, got, want)
		}
	}
	if got := causeOf("interruption triggered by rule 949110", 403); got != "" {
		t.Error(got)
	}
	for _, status := range []int{502, 302} {
		r, _, ok := parse(caddyLine(func(l, _ map[string]any) {
			l["status"], l["gw_cause"], l["gw_guards"] = status, "connection refused", "access"
		}))
		if !ok || r.Refused != "access" || r.Cause != "" { // la page de connexion, pas la cible
			t.Error(r)
		}
	}
}
