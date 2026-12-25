package logs

import "time"

// recentMinutes est la durée que couvre Recent.
const recentMinutes = 10

// Recent compte les requêtes d'un site sur les dix dernières minutes. Les statistiques,
// par heure, ne permettent pas de prévenir à temps.
type Recent struct {
	Total   int
	Errors  int // réponses 5xx, hors refus d'une protection
	Blocked int // refusées par le pare-feu applicatif
}

// recentMinute compte les requêtes d'une minute.
type recentMinute struct {
	number int64 // depuis 1970
	Recent
}

// recentRing garde les dernières minutes d'un site.
type recentRing [recentMinutes]recentMinute

// countRecent compte r. Les noms inconnus sont ignorés : n'importe qui peut en inventer,
// et ils n'appartiennent à aucun site. l.mu est tenu.
func (l *Service) countRecent(r Request) {
	if r.Site == "" {
		return
	}
	ring := l.recent[r.Site]
	if ring == nil {
		ring = &recentRing{}
		l.recent[r.Site] = ring
	}
	n := l.options.Now().Unix() / 60
	m := &ring[n%recentMinutes]
	if m.number != n {
		*m = recentMinute{number: n}
	}
	m.Total++
	switch {
	case r.Refused == "waf":
		m.Blocked++
	case r.Refused == "" && r.Status >= 500:
		m.Errors++
	}
}

// Recent renvoie ce que chaque site a reçu depuis dix minutes. Un site dont rien n'est
// journalisé n'y figure pas.
func (l *Service) Recent() map[string]Recent {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.options.Now().Unix() / int64(time.Minute/time.Second)
	out := map[string]Recent{}
	for site, ring := range l.recent {
		var sum Recent
		for _, m := range ring {
			if m.number > now-recentMinutes && m.number <= now {
				sum.Total += m.Total
				sum.Errors += m.Errors
				sum.Blocked += m.Blocked
			}
		}
		if sum.Total == 0 {
			delete(l.recent, site)
			continue
		}
		out[site] = sum
	}
	return out
}
