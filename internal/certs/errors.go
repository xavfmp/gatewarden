package certs

import (
	"bytes"
	"encoding/json"
	"sync"
	"time"
)

// Bornes : une ligne de journal, et le message conservé (en caractères).
const (
	maxLine    = 64 << 10
	maxMessage = 500
)

// failure est le dernier échec d'obtention pour un nom.
type failure struct {
	message string
	at      time.Time
}

// Collector lit les journaux JSON de Caddy, qu'on lui écrit, et retient pour
// chaque nom le dernier échec d'obtention ou de renouvellement.
type Collector struct {
	mu      sync.Mutex
	partial []byte // début de ligne en attente de sa fin
	skip    bool   // la ligne en cours est trop longue, on l'ignore
	failed  map[string]failure
}

// NewCollector crée un collecteur vide.
func NewCollector() *Collector { return &Collector{failed: map[string]failure{}} }

// Write découpe p en lignes ; il n'échoue jamais, pour ne pas gêner la copie des
// journaux.
func (c *Collector) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rest := p
	for {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			break
		}
		if !c.skip {
			c.line(append(c.partial, rest[:i]...))
		}
		c.partial, c.skip, rest = c.partial[:0], false, rest[i+1:]
	}
	if c.skip = c.skip || len(c.partial)+len(rest) > maxLine; c.skip {
		c.partial = nil
	} else {
		c.partial = append(c.partial, rest...)
	}
	return len(p), nil
}

// line retient l'échec décrit par une ligne, si elle en décrit un.
func (c *Collector) line(line []byte) {
	var e struct {
		TS         float64 `json:"ts"`
		Logger     string  `json:"logger"`
		Msg        string  `json:"msg"`
		Identifier string  `json:"identifier"`
		Error      string  `json:"error"`
	}
	if json.Unmarshal(line, &e) != nil || e.Identifier == "" || e.Msg != "could not get certificate from issuer" ||
		(e.Logger != "tls.obtain" && e.Logger != "tls.renew") {
		return
	}
	if r := []rune(e.Error); len(r) > maxMessage {
		e.Error = string(r[:maxMessage])
	}
	c.failed[e.Identifier] = failure{e.Error, time.Unix(int64(e.TS), 0)}
}

// Error renvoie le dernier échec retenu pour domain.
func (c *Collector) Error(domain string) (message string, at time.Time, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.failed[domain]
	return f.message, f.at, ok
}
