package logs

import (
	"testing"

	"gatewarden/internal/host"
)

// TestCounters : les compteurs suivent les requêtes par site, et ne baissent pas quand
// l'historique est vidé.
func TestCounters(t *testing.T) {
	l := start(t, temp(t), Options{})
	send(l, "a.fr", host.LogFull, now, 3)
	send(l, "b.fr", host.LogStats, now, 2)
	check := func() {
		t.Helper()
		got := l.Counters()
		a, b := got["a.fr"], got["b.fr"]
		var requests, timed int64
		for i := range a.Status {
			requests += a.Status[i]
			timed += a.Durations[i]
		}
		if requests != 3 || timed != 3 || a.Sent != 3*(b.Sent/2) || a.Sent == 0 || a.Millis*2 != b.Millis*3 {
			t.Fatalf("%+v %+v", a, b)
		}
	}
	check()
	if err := l.Clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	check()
	// Un WebSocket compte comme requête, pas dans les durées ; un refus garde son auteur.
	l.mu.Lock()
	l.countSinceStart(Request{Site: "c.fr", Status: 101, Duration: 9_000_000})
	l.countSinceStart(Request{Site: "c.fr", Status: 403, Duration: 60, Refused: "waf"})
	l.mu.Unlock()
	if c := l.Counters()["c.fr"]; c.Status != [6]int64{1: 1, 4: 1} || c.Durations != [6]int64{1: 1} || c.Millis != 60 || c.Refused != [3]int64{2: 1} {
		t.Fatalf("%+v", c)
	}
}
