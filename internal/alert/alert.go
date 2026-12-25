// Package alert prévient l'administrateur quand quelque chose casse, puis quand c'est
// réparé, sans l'inonder.
//
// Trois parties, qui ne se connaissent que par des types simples : les sondes
// (probes.go) disent quels problèmes existent à cet instant ; le suivi (tracker.go)
// décide lesquels méritent un message ; les canaux (channel.go) l'envoient. Le service
// (service.go) les enchaîne chaque minute.
//
// Aucune donnée de visiteur n'entre ici : ni adresse, ni chemin.
package alert

import (
	"time"

	"gatewarden/internal/store"
)

// Problem est ce qu'une sonde voit maintenant.
type Problem = store.Problem

// Alert est un problème qui a duré assez pour qu'on en parle.
type Alert = store.Alert

// Sortes de problèmes.
const (
	Connector   = "connector"   // connecteur muet
	Target      = "target"      // cible d'un site qui ne répond plus
	Certificate = "certificate" // expiré, bientôt expiré, ou impossible à obtenir
	Errors      = "errors"      // trop de réponses 5xx
	WAF         = "waf"         // vague de blocages
	Config      = "config"      // configuration refusée par Caddy
	CrowdSec    = "crowdsec"    // CrowdSec ne répond plus, ou refuse la clé
	Disk        = "disk"        // disque presque plein
	Backup      = "backup"      // plus de sauvegarde automatique depuis 30 heures
)

// Kinds les énumère, dans l'ordre où un message en parle.
var Kinds = []string{Config, Disk, Backup, CrowdSec, Connector, Target, Errors, Certificate, WAF}

// rule dit combien de minutes un problème doit durer avant l'alerte, puis être absent
// avant d'être réglé.
type rule struct{ open, close int }

// ruleFor renvoie la règle de p.
func ruleFor(p Problem) rule {
	switch p.Kind {
	case Connector:
		return rule{5, 2}
	case Target:
		return rule{2, 1} // trois échecs, un par minute ; deux réussites
	case Certificate:
		if p.Detail == "failed" {
			return rule{60, 0}
		}
		// Après un long arrêt, Caddy renouvelle au démarrage ce qui a expiré.
		return rule{10, 0}
	case Errors:
		return rule{0, 10}
	case WAF:
		return rule{0, 30}
	case CrowdSec:
		return rule{10, 0}
	case Disk:
		return rule{0, 10}
	case Backup:
		// Après un long arrêt, la sauvegarde manquée est rattrapée au bout de dix minutes.
		return rule{30, 0}
	}
	return rule{}
}

// Message est ce qu'il y a à dire, en une fois.
type Message struct {
	New    []Alert // nouveaux problèmes
	Again  []Alert // rappel de ceux qui durent
	Solved []Alert // problèmes réglés
}

// alertKey distingue une alerte sans dépendre de son numéro, absent si la base est en panne.
type alertKey struct {
	kind, subject string
	since         int64
}

func keyOf(a Alert) alertKey { return alertKey{a.Kind, a.Subject, a.Since.Unix()} }

// merge renvoie un seul message, à jour, à partir de older, resté en attente, et de m.
func merge(older, m *Message) *Message {
	if older == nil {
		return m
	}
	latest, untold := map[alertKey]bool{}, map[alertKey]bool{}
	for _, list := range [][]Alert{m.New, m.Again, m.Solved} {
		for _, a := range list {
			latest[keyOf(a)] = true
		}
	}
	keep := func(list []Alert) (out []Alert) {
		for _, a := range list {
			if !latest[keyOf(a)] {
				out = append(out, a)
			}
		}
		return out
	}
	for _, a := range older.New {
		untold[keyOf(a)] = true
	}
	out := &Message{New: append(keep(older.New), m.New...), Again: keep(older.Again), Solved: append(keep(older.Solved), m.Solved...)}
	for _, a := range m.Again {
		if untold[keyOf(a)] { // ce canal n'en a encore rien dit
			out.New = append(out.New, a)
		} else {
			out.Again = append(out.Again, a)
		}
	}
	return out
}

// without renvoie m sans les alertes de stale. m n'est pas modifié : les canaux le partagent.
func (m *Message) without(stale map[alertKey]bool) *Message {
	if len(stale) == 0 {
		return m
	}
	keep := func(list []Alert) (out []Alert) {
		for _, a := range list {
			if !stale[keyOf(a)] {
				out = append(out, a)
			}
		}
		return out
	}
	return &Message{New: keep(m.New), Again: keep(m.Again), Solved: keep(m.Solved)}
}

// all renvoie toutes les alertes de m.
func (m *Message) all() []Alert {
	return append(append(append([]Alert{}, m.New...), m.Again...), m.Solved...)
}

// inZone écrit t à l'heure de loc.
func inZone(t time.Time, loc *time.Location, layout string) string {
	s := t.In(loc).Format(layout)
	if loc == time.UTC { // sans quoi l'heure paraîtrait fausse
		s += " UTC"
	}
	return s
}
