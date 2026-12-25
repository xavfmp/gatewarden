package logs

import (
	"fmt"
	"testing"
	"time"

	"gatewarden/internal/host"
)

// TestRecent : dix minutes glissantes, par site ; les refus d'une protection ne sont pas
// des erreurs du site, et les noms inconnus ne remplissent pas la mémoire.
func TestRecent(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	l := start(t, temp(t), Options{Now: func() time.Time { return clock }})
	hit := func(site string, status int, extra string, level host.LogLevel, n int) {
		for range n {
			fmt.Fprintf(l, `{"logger":"http.log.access.requests","ts":1,"request":{"host":"x","uri":"/"},"status":%d,"gw_site":%q,"gw_log":%q%s}`+"\n", status, site, level, extra)
		}
	}
	const waf = `,"gw_guards":"access,waf","gw_passed_access":"1"`
	hit("a.fr", 200, "", host.LogFull, 5)
	hit("a.fr", 502, "", host.LogStats, 3)
	hit("a.fr", 403, waf, host.LogFull, 4)
	hit("a.fr", 503, waf, host.LogFull, 1) // refusée par le pare-feu, quel que soit le code
	clock = clock.Add(5 * time.Minute)
	hit("a.fr", 500, "", host.LogFull, 2)
	for i := range 100 {
		hit("", 500, fmt.Sprintf(`,"x":%d`, i), host.LogFull, 1)
	}
	if got := l.Recent(); len(got) != 1 || got["a.fr"] != (Recent{Total: 15, Errors: 5, Blocked: 5}) {
		t.Fatal(got)
	}
	clock = clock.Add(6 * time.Minute)
	if got := l.Recent(); got["a.fr"] != (Recent{Total: 2, Errors: 2}) {
		t.Fatal(got)
	}
	clock = clock.Add(5 * time.Minute)
	if got := l.Recent(); len(got) != 0 || len(l.recent) != 0 {
		t.Fatal(got, l.recent)
	}
	hit("a.fr", 500, "", host.LogFull, 1)
	clock = clock.Add(-24 * time.Hour) // horloge reculée
	if got := l.Recent(); len(got) != 0 {
		t.Fatal(got)
	}
}
