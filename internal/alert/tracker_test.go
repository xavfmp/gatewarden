package alert

import (
	"fmt"
	"testing"
	"time"
)

// bench fait défiler les minutes devant un suivi.
type bench struct {
	t      *testing.T
	tr     *Tracker
	now    time.Time
	watch  func(kind, subject string) Sight
	quiet  bool
	silent int // minutes sans message
}

func newBench(t *testing.T, open ...Alert) *bench {
	return &bench{t: t, tr: NewTracker(time.Minute, open), now: time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC),
		watch: func(string, string) Sight { return Watched }}
}

// step avance de d et montre seen.
func (b *bench) step(d time.Duration, seen ...Problem) *Message {
	b.now = b.now.Add(d)
	b.tr.Observe(b.now, seen, b.watch)
	return b.tr.Message(b.now, b.quiet)
}

// until compte les minutes avant un message, limit au plus.
func (b *bench) until(limit int, seen ...Problem) (int, *Message) {
	b.t.Helper()
	for i := 1; i <= limit; i++ {
		if m := b.step(time.Minute, seen...); m != nil {
			return i, m
		}
	}
	b.t.Fatalf("aucun message en %d minutes", limit)
	return 0, nil
}

// none vérifie n minutes de silence.
func (b *bench) none(n int, seen ...Problem) {
	b.t.Helper()
	for i := 1; i <= n; i++ {
		if m := b.step(time.Minute, seen...); m != nil {
			b.t.Fatalf("minute %d : message inattendu %+v", i, m)
		}
	}
}

func sizes(m *Message) string { return fmt.Sprint(len(m.New), len(m.Again), len(m.Solved)) }

// TestTracker : chaque sorte de problème attend son délai, prévient une fois, puis dit
// que c'est réglé. Le premier tour compte pour zéro.
func TestTracker(t *testing.T) {
	for _, c := range []struct {
		problem     Problem
		open, close int // tours
	}{
		{Problem{Kind: Connector, Subject: "nas"}, 6, 3},
		{Problem{Kind: Target, Subject: "a.fr", Detail: "refused"}, 3, 2},
		{Problem{Kind: Certificate, Subject: "a.fr", Detail: "expired"}, 11, 1},
		{Problem{Kind: Certificate, Subject: "a.fr", Detail: "failed"}, 61, 1},
		{Problem{Kind: Errors, Subject: "a.fr", Count: 25}, 1, 11},
		{Problem{Kind: WAF, Subject: "a.fr", Count: 120}, 1, 31},
		{Problem{Kind: Config}, 1, 1},
		{Problem{Kind: CrowdSec, Detail: "unreachable"}, 11, 1},
		{Problem{Kind: Disk, Count: 300}, 1, 11},
	} {
		t.Run(c.problem.Kind+c.problem.Detail, func(t *testing.T) {
			b := newBench(t)
			b.none(3)
			start := b.now.Add(time.Minute)
			n, m := b.until(100, c.problem)
			if n != c.open || sizes(m) != "1 0 0" || m.New[0].Subject != c.problem.Subject || !m.New[0].Since.Equal(start) {
				t.Fatal(n, m, start)
			}
			b.none(30, c.problem)
			n, m = b.until(100)
			if n != c.close || sizes(m) != "0 0 1" || m.Solved[0].Ended.IsZero() {
				t.Fatal(n, m)
			}
			b.none(100)
		})
	}
}

// TestTrackerBlip : un échec isolé ne compte pas, et n'avance pas le suivant.
func TestTrackerBlip(t *testing.T) {
	b, p := newBench(t), Problem{Kind: Target, Subject: "a.fr"}
	for range 10 {
		b.none(2, p)
		b.none(1)
	}
	b.until(3, p)
	b.none(1) // une seule réussite ne suffit pas
	b.none(5, p)
}

// TestTrackerDetail : un certificat qu'on n'obtient pas alerte dès qu'il expire.
func TestTrackerDetail(t *testing.T) {
	b := newBench(t)
	b.none(20, Problem{Kind: Certificate, Subject: "a.fr", Detail: "failed"})
	n, m := b.until(5, Problem{Kind: Certificate, Subject: "a.fr", Detail: "expired"})
	if n != 1 || m.New[0].Detail != "expired" {
		t.Fatal(n, m)
	}
}

// TestTrackerQuiet : regroupement, plafond, rappel, problème instable, horloge.
func TestTrackerQuiet(t *testing.T) {
	many := func(from, to int) (out []Problem) {
		for i := from; i < to; i++ {
			out = append(out, Problem{Kind: Target, Subject: fmt.Sprintf("s%02d.fr", i)})
		}
		return out
	}
	t.Run("groupe", func(t *testing.T) {
		b := newBench(t)
		if n, m := b.until(5, many(0, 20)...); n != 3 || sizes(m) != "20 0 0" || m.New[0].Subject != "s00.fr" {
			t.Fatal(n, m)
		}
		if _, m := b.until(5); sizes(m) != "0 0 20" {
			t.Fatal(m)
		}
	})
	t.Run("plafond", func(t *testing.T) {
		b, messages := newBench(t), 0
		var last *Message
		for i := 1; i <= 50; i++ { // un site de plus tombe chaque minute
			if m := b.step(time.Minute, many(0, i)...); m != nil {
				messages, last = messages+1, m
			}
		}
		if messages != 6 {
			t.Fatal(messages)
		}
		// La première place se libère une heure après le premier message.
		if n, m := b.until(30, many(0, 50)...); n != 13 || len(m.New) != 44 {
			t.Fatal(n, len(m.New), len(last.New))
		}
	})
	t.Run("tombe et revient pendant le plafond", func(t *testing.T) {
		b := newBench(t)
		for i := 1; i <= 8; i++ {
			b.step(time.Minute, many(0, i)...)
		}
		extra := append(many(0, 8), Problem{Kind: Config})
		b.none(5, extra...)
		_, m := b.until(60, many(0, 8)...)
		for _, a := range append(m.New, m.Solved...) {
			if a.Kind == Config {
				t.Fatal("problème passé inaperçu puis réglé : rien à dire", m)
			}
		}
	})
	t.Run("rappel", func(t *testing.T) {
		b := newBench(t)
		b.until(5, many(0, 2)...)
		b.none(24*60-1, many(0, 2)...)
		if m := b.step(time.Minute, many(0, 2)...); m == nil || sizes(m) != "0 2 0" {
			t.Fatal(m)
		}
		b.none(24*60-1, many(0, 2)...)
	})
	t.Run("instable", func(t *testing.T) {
		b, p := newBench(t), Problem{Kind: Target, Subject: "a.fr"}
		for i := range 3 {
			_, m := b.until(5, p)
			if m.New[0].Unstable != (i == 2) {
				t.Fatal(i, m)
			}
			if i < 2 {
				b.until(5)
			}
		}
		for range 10 { // il continue : plus un mot
			b.none(5)
			b.none(5, p)
		}
		if n, m := b.until(90); n != 61 || sizes(m) != "0 0 1" {
			t.Fatal(n, m)
		}
	})
	t.Run("horloge", func(t *testing.T) {
		b, p := newBench(t), Problem{Kind: Connector, Subject: "nas"}
		b.none(2)
		if m := b.step(8*time.Hour, p); m != nil {
			t.Fatal("alerte au réveil", m)
		}
		b.none(3, p)
		b.until(3, p)
		if m := b.step(8*time.Hour, p); m != nil {
			t.Fatal("rappel au réveil", m)
		}
		if m := b.step(-30*24*time.Hour, p); m != nil {
			t.Fatal("horloge reculée", m)
		}
		if n, m := b.until(24*60+2, p); n < 24*60-2 || sizes(m) != "0 1 0" {
			t.Fatal("rappel perdu après un recul", n, m)
		}
	})
	t.Run("sans canal", func(t *testing.T) {
		b := newBench(t)
		b.quiet = true
		b.none(10, many(0, 2)...)
		b.none(10, many(0, 1)...)
		b.quiet = false // un canal vient d'être réglé
		if n, m := b.until(1, many(0, 1)...); n != 1 || sizes(m) != "1 0 0" {
			t.Fatal(n, m)
		}
	})
}

// TestTrackerRestart : ce qui était annoncé ne l'est pas deux fois ; ce qui n'est plus
// surveillé se ferme en silence ; ce qu'on ne sait plus voir reste en l'état.
func TestTrackerRestart(t *testing.T) {
	at := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	told := Alert{ID: 7, Problem: Problem{Kind: Target, Subject: "a.fr"}, Since: at, Told: at}
	untold := Alert{ID: 8, Problem: Problem{Kind: Target, Subject: "b.fr"}, Since: at}
	b := newBench(t, told, untold)
	if m := b.step(time.Minute, told.Problem, untold.Problem); m == nil || sizes(m) != "1 0 0" || m.New[0].Subject != "b.fr" {
		t.Fatal(m)
	}
	b.watch = func(_, subject string) Sight {
		if subject == "a.fr" {
			return Unwatched
		}
		return Unknown
	}
	b.none(20)
	var ended []string
	for _, a := range b.tr.Changed() {
		if !a.Ended.IsZero() {
			ended = append(ended, a.Subject)
		}
	}
	if fmt.Sprint(ended) != "[a.fr]" {
		t.Fatal(ended)
	}
	b.watch = func(string, string) Sight { return Watched }
	if n, m := b.until(3); n != 2 || m.Solved[0].Subject != "b.fr" || m.Solved[0].ID != 8 {
		t.Fatal(n, m)
	}
}

// TestTrackerUnknown : un problème naissant qu'on ne voit plus n'avance ni ne s'oublie.
func TestTrackerUnknown(t *testing.T) {
	b, p := newBench(t), Problem{Kind: Target, Subject: "a.fr"}
	b.none(2, p)
	b.watch = func(string, string) Sight { return Unknown }
	b.none(10)
	b.watch = func(string, string) Sight { return Watched }
	if n, _ := b.until(3, p); n != 1 {
		t.Fatal(n)
	}
}

// TestChanged : une alerte n'est à écrire que lorsqu'elle s'ouvre ou se ferme, et garde
// le numéro que la base lui donne.
func TestChanged(t *testing.T) {
	b, p := newBench(t), Problem{Kind: Config}
	b.step(time.Minute, p)
	changed := b.tr.Changed()
	if len(changed) != 1 {
		t.Fatal(changed)
	}
	changed[0].ID = 12
	b.tr.Saved()
	b.step(time.Minute, p)
	if n := len(b.tr.Changed()); n != 0 {
		t.Fatal(n)
	}
	if m := b.step(time.Minute); m.Solved[0].ID != 12 {
		t.Fatal(m)
	}
	if c := b.tr.Changed(); len(c) != 1 || c[0].Ended.IsZero() {
		t.Fatal(c)
	}
}
