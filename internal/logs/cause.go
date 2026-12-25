package logs

import "strings"

// Causes d'une réponse que Caddy donne à la place du site. L'interface les explique.
const (
	causeRefused     = "refused"     // rien n'écoute sur ce port
	causeName        = "name"        // nom de la cible introuvable
	causeUnreachable = "unreachable" // pas de chemin jusqu'à la machine
	causeTimeout     = "timeout"
	causeCertificate = "certificate" // certificat de la cible refusé
	causeTLS         = "tls"         // la cible ne parle pas HTTPS
	causeProtocol    = "protocol"    // la cible ne parle pas HTTP
	causeClosed      = "closed"      // connexion coupée avant la réponse
	causeOther       = "other"       // voir les journaux du conteneur
)

// causes reconnaît chaque cause à un morceau du message de Go. L'ordre compte : une
// recherche de nom trop longue est d'abord un nom introuvable.
var causes = []struct {
	cause string
	parts []string
}{
	{causeName, []string{": lookup ", "no such host"}},
	{causeRefused, []string{"connection refused"}},
	{causeUnreachable, []string{"no route to host", "network is unreachable", "host is down"}},
	{causeCertificate, []string{"x509: ", "failed to verify certificate"}},
	{causeTLS, []string{"tls: ", "server gave HTTP response to HTTPS client"}},
	{causeProtocol, []string{"malformed HTTP", "malformed MIME header"}},
	{causeTimeout, []string{"timeout", "deadline exceeded"}},
	{causeClosed, []string{"EOF", "connection reset", "broken pipe", "server closed"}},
}

// causeOf traduit le message d'erreur de Caddy pour une réponse status. Seules les
// pannes en ont une : un refus du WAF passe aussi par une erreur.
func causeOf(message string, status int) string {
	if message == "" || status < 500 {
		return ""
	}
	for _, c := range causes {
		for _, part := range c.parts {
			if strings.Contains(message, part) {
				return c.cause
			}
		}
	}
	return causeOther
}
