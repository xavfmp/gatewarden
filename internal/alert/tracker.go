package alert

import (
	"slices"
	"strings"
	"time"
)

// Sight dit ce qu'on sait d'un problème qu'aucune sonde ne signale.
type Sight int

const (
	// Watched : la sonde a regardé, tout va bien.
	Watched Sight = iota
	// Unknown : la sonde n'a pas pu se prononcer. Rien ne change.
	Unknown
	// Unwatched : plus surveillé (site supprimé, alerte coupée). L'alerte se ferme sans
	// message : « réparé » serait faux.
	Unwatched
)

const (
	maxPerHour  = 6  // messages
	flapping    = 3  // ouvertures en une heure qui rendent un problème instable
	hourMinutes = 60 // en minutes du suivi
	dayMinutes  = 24 * hourMinutes
)

// Tracker suit les problèmes d'un tour à l'autre. Il ne compte que le temps pendant
// lequel il a regardé : une machine qui sort de veille n'a rien vu tomber.
type Tracker struct {
	minute time.Duration // une minute, plus court dans les essais
	last   time.Time     // tour précédent
	states map[key]*state
	opened map[key][]time.Time // ouvertures de la dernière heure
	solved []*Alert            // à annoncer
	sent   []time.Time         // messages de la dernière heure
	dirty  []*Alert            // à enregistrer
	silent []Alert             // closes sans message au dernier tour
}

// key désigne un problème.
type key struct{ kind, subject string }

// state est un problème, ouvert ou naissant.
type state struct {
	alert     *Alert
	open      bool
	seen      bool          // au tour précédent
	bad, good time.Duration // temps observé, avec et sans le problème
}

// NewTracker reprend les alertes en cours. minute vaut une minute, sauf dans les essais.
func NewTracker(minute time.Duration, open []Alert) *Tracker {
	t := &Tracker{minute: minute, states: map[key]*state{}, opened: map[key][]time.Time{}}
	for _, a := range open {
		t.states[key{a.Kind, a.Subject}] = &state{alert: &a, open: true, seen: true}
	}
	return t
}

// minutes convertit n minutes.
func (t *Tracker) minutes(n int) time.Duration { return time.Duration(n) * t.minute }

// recent ne garde de times que la dernière heure. Une horloge reculée les oublie.
func (t *Tracker) recent(times []time.Time, now time.Time) []time.Time {
	return slices.DeleteFunc(times, func(at time.Time) bool { return at.After(now) || now.Sub(at) >= t.minutes(hourMinutes) })
}

// Observe tient compte d'un tour : seen, ce que les sondes signalent à now ; sight, ce
// qu'elles savent du reste.
func (t *Tracker) Observe(now time.Time, seen []Problem, sight func(kind, subject string) Sight) {
	var elapsed time.Duration
	if !t.last.IsZero() {
		elapsed = min(max(now.Sub(t.last), 0), t.minutes(2))
	}
	t.last = now
	for k, times := range t.opened {
		if t.opened[k] = t.recent(times, now); len(t.opened[k]) == 0 {
			delete(t.opened, k)
		}
	}
	t.silent = nil
	present := map[key]bool{}
	for _, p := range seen {
		k := key{p.Kind, p.Subject}
		if present[k] {
			continue
		}
		present[k] = true
		s := t.states[k]
		if s == nil {
			s = &state{alert: &Alert{Problem: p, Since: now}}
			t.states[k] = s
		} else if s.seen {
			s.bad += elapsed
		}
		s.seen, s.good, s.alert.Problem = true, 0, p
		// Une demi-minute de tolérance : les tours ne sont pas réguliers à la milliseconde.
		if !s.open && s.bad+t.minute/2 >= t.minutes(ruleFor(p).open) {
			s.open = true
			t.opened[k] = append(t.opened[k], now)
			s.alert.Unstable = len(t.opened[k]) >= flapping
			t.dirty = append(t.dirty, s.alert)
		}
	}
	for k, s := range t.states {
		if present[k] {
			continue
		}
		switch sight(k.kind, k.subject) {
		case Unknown:
			continue
		case Unwatched:
			if s.open {
				t.end(s, now)
				t.silent = append(t.silent, *s.alert)
			}
			delete(t.states, k)
			continue
		}
		if !s.open {
			delete(t.states, k)
			continue
		}
		if !s.seen {
			s.good += elapsed
		}
		s.seen = false
		wait := ruleFor(s.alert.Problem).close
		if s.alert.Unstable { // une heure de calme avant d'y croire
			wait = hourMinutes
		}
		if s.good+t.minute/2 >= t.minutes(wait) {
			t.end(s, now)
			delete(t.states, k)
			if !s.alert.Told.IsZero() { // sinon, personne n'en a entendu parler
				t.solved = append(t.solved, s.alert)
			}
		}
	}
}

// end ferme l'alerte de s.
func (t *Tracker) end(s *state, now time.Time) {
	s.alert.Ended = now
	if !slices.Contains(t.dirty, s.alert) {
		t.dirty = append(t.dirty, s.alert)
	}
}

// Silent renvoie les alertes que le dernier tour a closes sans rien en dire.
func (t *Tracker) Silent() []Alert { return t.silent }

// Open renvoie les alertes en cours.
func (t *Tracker) Open() (list []Alert) {
	for _, s := range t.states {
		if s.open {
			list = append(list, *s.alert)
		}
	}
	slices.SortFunc(list, compare)
	return list
}

// Changed renvoie les alertes ouvertes ou fermées depuis Saved, à enregistrer. Le
// numéro que la base leur donne y est écrit.
func (t *Tracker) Changed() []*Alert { return t.dirty }

// Saved oublie ce que Changed a renvoyé.
func (t *Tracker) Saved() { t.dirty = nil }

// Message renvoie ce qu'il y a à dire à now, ou nil. Avec quiet, faute de canal, rien
// n'est annoncé : les problèmes en cours le seront dès qu'il y en aura un.
func (t *Tracker) Message(now time.Time, quiet bool) *Message {
	if quiet {
		t.solved = nil
		return nil
	}
	m := &Message{}
	var told []*Alert
	remind := false
	for _, s := range t.states {
		if !s.open {
			continue
		}
		if s.alert.Told.After(now) { // horloge reculée
			s.alert.Told = now
		}
		if s.alert.Told.IsZero() {
			m.New = append(m.New, *s.alert)
		} else {
			told = append(told, s.alert)
			remind = remind || now.Sub(s.alert.Told) >= t.minutes(dayMinutes)
		}
	}
	for _, a := range t.solved {
		m.Solved = append(m.Solved, *a)
	}
	if remind { // un seul rappel pour tous
		for _, a := range told {
			m.Again = append(m.Again, *a)
		}
	}
	if len(m.New)+len(m.Again)+len(m.Solved) == 0 {
		return nil
	}
	if t.sent = t.recent(t.sent, now); len(t.sent) >= maxPerHour {
		return nil // tout ce qui reste à dire tiendra dans le prochain message
	}
	t.sent = append(t.sent, now)
	t.solved = nil
	for _, s := range t.states {
		if s.open && (s.alert.Told.IsZero() || remind) {
			s.alert.Told = now
		}
	}
	for _, list := range [][]Alert{m.New, m.Again, m.Solved} {
		slices.SortFunc(list, compare)
	}
	return m
}

// compare range les alertes par sorte, puis par nom.
func compare(a, b Alert) int {
	if d := slices.Index(Kinds, a.Kind) - slices.Index(Kinds, b.Kind); d != 0 {
		return d
	}
	return strings.Compare(a.Subject, b.Subject)
}
