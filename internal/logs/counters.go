package logs

// StatusNames nomme les cases de Counters.Status ; « none » : visiteur parti avant la réponse.
var StatusNames = [6]string{"none", "1xx", "2xx", "3xx", "4xx", "5xx"}

// RefuserNames nomme les cases de Counters.Refused.
var RefuserNames = refusers

// Counters compte les requêtes d'un site depuis le démarrage. Contrairement aux
// statistiques, ces nombres ne baissent jamais, même quand l'historique est nettoyé ou
// vidé : un outil de supervision en déduit un débit.
type Counters struct {
	Status    [6]int64
	Refused   [3]int64
	Received  int64    // octets
	Sent      int64    // octets
	Durations [6]int64 // par tranche, WebSocket exclus : voir DurationLimits, la dernière est sans borne
	Millis    int64    // somme des durées de Durations
}

// DurationLimits renvoie les bornes hautes des tranches de Counters.Durations, en millisecondes.
func DurationLimits() [5]int64 { return durationLimits }

// Counters renvoie les compteurs de chaque site depuis le démarrage, par premier domaine ;
// "" réunit les noms inconnus.
func (l *Service) Counters() map[string]Counters {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]Counters, len(l.counters))
	for site, c := range l.counters {
		out[site] = *c
	}
	return out
}

// countSinceStart ajoute r aux compteurs. l.mu est pris.
func (l *Service) countSinceStart(r Request) {
	var one counts
	one.add(r, false)
	c := l.counters[r.Site]
	if c == nil {
		c = &Counters{}
		l.counters[r.Site] = c
	}
	for i, n := range one.Status {
		c.Status[i] += n
	}
	for i, n := range one.Refused {
		c.Refused[i] += n
	}
	c.Received += one.Received
	c.Sent += one.Sent
	for i, n := range one.Durations {
		c.Durations[i] += n
		c.Millis += n * r.Duration
	}
}
