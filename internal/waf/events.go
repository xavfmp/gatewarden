// Package waf lit dans les journaux de Caddy les requêtes que le pare-feu
// applicatif a refusées, ou qu'il aurait refusées.
//
// Coraza y recopie ce qu'il a reconnu, qui peut être un mot de passe : ces lignes
// s'arrêtent ici. On n'en garde que les règles, le site, le chemin, le
// type de contenu et l'adresse.
package waf

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gatewarden/internal/caddylog"
)

// Rule est une règle qui a reconnu une requête.
type Rule struct {
	ID      int    `json:"id"`
	Message string `json:"message"`
	Target  string `json:"target"` // champ visé (« ARGS:q »), sans sa valeur
}

// Event est une requête refusée, ou qui l'aurait été sur un site en observation.
type Event struct {
	Ref     string `json:"ref"`  // donnée au visiteur par la page de blocage
	Host    string `json:"host"` // nom demandé ; vide si inconnu
	Path    string `json:"path"` // sans ses paramètres
	Type    string `json:"type"` // type de contenu, sans ses paramètres ; vide si absent ou invraisemblable
	IP      string `json:"ip"`
	At      int64  `json:"at"` // secondes Unix
	Blocked bool   `json:"blocked"`
	Rules   []Rule `json:"rules"`
}

const (
	loggerName = "http.handlers.waf"
	violation  = "WAF rule violation detected"
	// Règles ajoutées par caddycfg : les deux premières refusent un corps trop
	// gros et disent la même chose, la dernière donne le site et le type de contenu.
	bodySizeRule, readSizeRule, siteRule = 1001, 1002, 1003
	// Une requête reste en attente tant qu'on ne sait pas si elle est refusée ;
	// la plupart ne le sont pas, on oublie les plus anciennes.
	maxPending = 1000
	maxRules   = 30
	hours      = 24
)

// pending est une requête dont des règles ont parlé.
type pending struct {
	Event
	published bool
}

// hour compte les requêtes signalées en une heure.
type hour struct {
	start             int64 // numéro de l'heure depuis 1970
	blocked, observed int
}

// Collector lit les journaux JSON de Caddy, qu'on lui écrit, et retient les
// dernières requêtes signalées.
type Collector struct {
	// OnEvent, facultatif, reçoit chaque requête signalée, avec toutes ses règles. À
	// régler avant la première écriture ; elle ne doit pas attendre.
	OnEvent func(Event)

	mu      sync.Mutex
	out     io.Writer
	lines   caddylog.Lines
	size    int
	events  []*pending // la plus récente en dernier
	pending map[string]*pending
	order   []string // clés de pending, la plus ancienne d'abord
	counts  [hours]hour
}

// NewCollector crée un collecteur qui garde size événements et recopie dans out
// les lignes sans rapport avec le WAF.
func NewCollector(size int, out io.Writer) *Collector {
	c := &Collector{out: out, size: size, pending: map[string]*pending{}}
	c.lines = caddylog.Lines{Line: c.line, TooLong: func(start []byte) {
		if !fromWAF(start) {
			c.copy(start)
		}
	}}
	return c
}

// Write lit p ; elle n'échoue jamais, pour ne pas gêner Caddy.
func (c *Collector) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines.Write(p)
	return len(p), nil
}

// fromWAF dit si une ligne peut venir du WAF, même incomplète.
func fromWAF(line []byte) bool { return bytes.Contains(line, []byte(loggerName)) }

// copy recopie une ligne dans la sortie.
func (c *Collector) copy(line []byte) { c.out.Write(append(slices.Clone(line), '\n')) }

// line traite une ligne du journal.
func (c *Collector) line(line []byte) {
	if !fromWAF(line) {
		c.copy(line)
		return
	}
	var e struct {
		TS       float64 `json:"ts"`
		Logger   string  `json:"logger"`
		Msg      string  `json:"msg"`
		Hostname string  `json:"hostname"`
		URI      string  `json:"uri"`
		ClientIP string  `json:"client_ip"`
		UniqueID string  `json:"unique_id"`
		TxID     string  `json:"tx_id"`
	}
	if json.Unmarshal(line, &e) != nil {
		return
	}
	if e.Logger != loggerName {
		c.copy(line)
		return
	}
	at := int64(e.TS)
	if e.Msg == violation {
		p := c.get(e.UniqueID, at)
		p.Host, p.Path, p.IP = site(e.Hostname), path(e.URI), cut(e.ClientIP, maxTarget)
		c.publish(p, true)
		return
	}
	f := fields(e.Msg)
	if f == nil {
		// Un message sur une requête peut citer son contenu ; les autres parlent
		// du WAF lui-même.
		if e.TxID == "" && e.UniqueID == "" && !clientRE.MatchString(e.Msg) {
			c.copy(line)
		}
		return
	}
	id, err := strconv.Atoi(f["id"])
	if err != nil || f["unique_id"] == "" {
		return
	}
	p := c.get(f["unique_id"], at)
	p.Path = path(f["uri"])
	if m := clientRE.FindStringSubmatch(e.Msg); m != nil {
		p.IP = m[1]
	}
	switch {
	case id == siteRule:
		name, contentType, _ := strings.Cut(f["data"], " ")
		p.Host, p.Type = site(name), mediaType(contentType)
		c.publish(p, false)
		if c.OnEvent != nil { // cette règle est la dernière
			e := p.Event
			e.Rules = slices.Clone(e.Rules)
			c.OnEvent(e)
		}
	case counting(id):
	case len(p.Rules) < maxRules:
		message := cut(f["msg"], maxText)
		if id == readSizeRule {
			id = bodySizeRule
		}
		if !slices.ContainsFunc(p.Rules, func(r Rule) bool { return r.ID == id }) {
			p.Rules = append(p.Rules, Rule{ID: id, Message: message, Target: target(f["data"])})
		}
	}
}

// counting dit si la règle id ne fait que compter ou décider : elle n'explique
// pas un refus.
func counting(id int) bool {
	group := id / 1000
	return group == 901 || group == 949 || group == 959 || group == 980
}

// get renvoie la requête ref, en la créant au besoin.
func (c *Collector) get(ref string, at int64) *pending {
	if p, ok := c.pending[ref]; ok {
		return p
	}
	if len(c.order) >= maxPending {
		delete(c.pending, c.order[0])
		c.order = c.order[1:]
	}
	p := &pending{Event: Event{Ref: cut(ref, maxTarget), At: at, Rules: []Rule{}}}
	c.pending[ref] = p
	c.order = append(c.order, ref)
	return p
}

// publish ajoute p aux événements, une seule fois. Une requête refusée l'est par
// deux lignes : le refus, puis la règle qui donne le site.
func (c *Collector) publish(p *pending, blocked bool) {
	if p.published {
		return
	}
	p.published, p.Blocked = true, blocked
	if len(c.events) >= c.size {
		c.events = slices.Delete(c.events, 0, 1)
	}
	c.events = append(c.events, p)

	n := p.At / 3600
	slot := &c.counts[n%hours]
	if slot.start != n {
		*slot = hour{start: n}
	}
	if blocked {
		slot.blocked++
	} else {
		slot.observed++
	}

	rules := []int{}
	for _, r := range p.Rules {
		rules = append(rules, r.ID)
	}
	line, _ := json.Marshal(map[string]any{"level": "warn", "ts": p.At, "logger": "gatewarden.waf",
		"msg": "requête signalée par le pare-feu", "blocked": blocked, "ref": p.Ref, "site": p.Host, "rules": rules})
	c.copy(line)
}

// Recent renvoie les événements gardés, le plus récent d'abord.
func (c *Collector) Recent() []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Event, 0, len(c.events))
	for _, p := range slices.Backward(c.events) {
		e := p.Event
		e.Rules = slices.Clone(e.Rules)
		out = append(out, e)
	}
	return out
}

// Counts renvoie combien de requêtes ont été refusées, ou l'auraient été, dans
// les 24 heures avant now, à une heure près.
func (c *Collector) Counts(now time.Time) (blocked, observed int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range c.counts {
		if h.start > now.Unix()/3600-hours {
			blocked += h.blocked
			observed += h.observed
		}
	}
	return blocked, observed
}
