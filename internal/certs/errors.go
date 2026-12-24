package certs

import (
	"encoding/json"
	"sync"
	"time"

	"gatewarden/internal/caddylog"
)

// maxMessage borne le message conservé, en caractères.
const maxMessage = 500

// failure est le dernier échec d'obtention pour un nom.
type failure struct {
	message string
	at      time.Time
}

// source distingue les échecs de l'autorité interne de ceux d'un serveur ACME :
// un hôte passé de l'un à l'autre ne doit pas hériter d'un ancien échec.
type source struct {
	domain   string
	internal bool
}

// Collector lit les journaux JSON de Caddy, qu'on lui écrit, et retient pour
// chaque nom le dernier échec d'obtention ou de renouvellement.
type Collector struct {
	mu     sync.Mutex
	lines  caddylog.Lines
	failed map[source]failure
}

// NewCollector crée un collecteur vide.
func NewCollector() *Collector {
	c := &Collector{failed: map[source]failure{}}
	c.lines.Line = c.line
	return c
}

// Write lit p ; elle n'échoue jamais, pour ne pas gêner la copie des journaux.
func (c *Collector) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines.Write(p)
	return len(p), nil
}

// line retient l'échec décrit par une ligne, si elle en décrit un.
func (c *Collector) line(line []byte) {
	var e struct {
		TS         float64 `json:"ts"`
		Logger     string  `json:"logger"`
		Msg        string  `json:"msg"`
		Identifier string  `json:"identifier"`
		Issuer     string  `json:"issuer"` // nom du dossier de l'émetteur
		Error      string  `json:"error"`
	}
	if json.Unmarshal(line, &e) != nil || e.Identifier == "" || e.Msg != "could not get certificate from issuer" ||
		(e.Logger != "tls.obtain" && e.Logger != "tls.renew") {
		return
	}
	if r := []rune(e.Error); len(r) > maxMessage {
		e.Error = string(r[:maxMessage])
	}
	c.failed[source{e.Identifier, e.Issuer == internalIssuer}] = failure{e.Error, time.Unix(int64(e.TS), 0)}
}

// Error renvoie le dernier échec retenu pour domain, auprès de l'autorité interne
// ou d'un serveur ACME.
func (c *Collector) Error(domain string, internal bool) (message string, at time.Time, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.failed[source{domain, internal}]
	return f.message, f.at, ok
}
