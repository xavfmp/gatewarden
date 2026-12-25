package logs

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"

	"gatewarden/internal/host"
	"gatewarden/internal/store"
	"gatewarden/internal/waf"
)

// fill remplit la base de l et renvoie son magasin.
func fill(t testing.TB, l *Service, requests ...Request) {
	t.Helper()
	if err := l.store.save(t.Context(), batch{requests: requests}); err != nil {
		t.Fatal(err)
	}
}

// ids renvoie les numéros des requêtes d'une page.
func ids(p Page) []int64 {
	out := []int64{}
	for _, r := range p.Requests {
		out = append(out, r.ID)
	}
	return out
}

// TestSearch : chaque filtre, seul et combiné.
func TestSearch(t *testing.T) {
	l := start(t, temp(t), Options{})
	at := now.UnixMilli()
	fill(t, l,
		Request{At: at - 9000, Site: "a.fr", Host: "a.fr", IP: "203.0.113.7", Method: "GET", Path: "/Soldes/100%_sur", Status: 200, Agent: "Firefox"},          // 1
		Request{At: at - 8000, Site: "b.fr", Host: "b.fr", IP: "203.0.113.99", Method: "POST", Path: "/x", Query: "id=…&page=…", Status: 404, Member: "alice"}, // 2
		Request{At: at - 7000, Site: "", Host: "robot.fr", IP: "2001:db8::1", Method: "GET", Path: "/wp-login.php", Status: 404},                               // 3
		Request{At: at - 6000, Site: "a.fr", Host: "a.fr", IP: "198.51.100.1", Method: "GET", Path: "/y", Status: 502, Referer: "https://Soldes.fr/"},          // 4
		Request{At: at - 5000, Site: "a.fr", Host: "a.fr", IP: "203.0.113.7", Method: "GET", Path: "/%C3%A9t%C3%A9", Status: 403, Refused: "waf", Ref: "aBc"},  // 5
		Request{At: at - 4000, Site: "a.fr", Host: "a.fr", IP: "203.0.113.7", Method: "GET", Path: `/"quote'`, Status: 503},                                    // 6
	)
	site := func(s string) *string { return &s }
	net := netip.MustParsePrefix
	for name, c := range map[string]struct {
		f    Filter
		want []int64
	}{
		"tout":              {Filter{}, []int64{6, 5, 4, 3, 2, 1}},
		"site":              {Filter{Site: site("a.fr")}, []int64{6, 5, 4, 1}},
		"autres noms":       {Filter{Site: site("")}, []int64{3}},
		"adresse":           {Filter{IP: net("203.0.113.7/32")}, []int64{6, 5, 1}},
		"réseau":            {Filter{IP: net("203.0.113.0/24")}, []int64{6, 5, 2, 1}},
		"réseau IPv6":       {Filter{IP: net("2001:db8::/32")}, []int64{3}},
		"membre":            {Filter{Member: "alice"}, []int64{2}},
		"code":              {Filter{Status: 404}, []int64{3, 2}},
		"classe":            {Filter{Class: 5}, []int64{6, 4}},
		"méthode":           {Filter{Method: "POST"}, []int64{2}},
		"refus":             {Filter{Refused: "waf"}, []int64{5}},
		"tout refus":        {Filter{Refused: "any"}, []int64{5}},
		"texte":             {Filter{Text: "soldes"}, []int64{4, 1}},
		"texte tel quel":    {Filter{Text: "%_S"}, []int64{1}},
		"pourcent seul":     {Filter{Text: "00%x"}, []int64{}},
		"navigateur":        {Filter{Text: "firefox"}, []int64{1}},
		"texte accentué":    {Filter{Text: "été"}, []int64{5}},
		"référence":         {Filter{Text: "aBc"}, []int64{5}},
		"adresse affichée":  {Filter{Text: "/x?id=…&p"}, []int64{2}},
		"adresse tapée":     {Filter{Text: "/x?ID=12&page"}, []int64{2}},
		"paramètre":         {Filter{Text: "page="}, []int64{2}},
		"nos sites":         {Filter{Site: site("*")}, []int64{6, 5, 4, 2, 1}},
		"guillemets":        {Filter{Text: `"quote'`}, []int64{6}},
		"nom demandé":       {Filter{Text: "robot.fr"}, []int64{3}},
		"depuis":            {Filter{From: at - 5000}, []int64{6, 5}},
		"jusqu'à":           {Filter{To: at - 8000}, []int64{1}},
		"période":           {Filter{From: at - 8000, To: at - 6000}, []int64{3, 2}},
		"combinés":          {Filter{Site: site("a.fr"), IP: net("203.0.113.0/24"), Class: 4, Text: "T"}, []int64{5}},
		"rien":              {Filter{Site: site("c.fr")}, []int64{}},
		"avant la première": {Filter{Before: 1}, []int64{}},
	} {
		p, err := l.Search(t.Context(), c.f)
		if err != nil || !reflect.DeepEqual(ids(p), c.want) || p.Next != 0 || p.Last != 6 {
			t.Errorf("%s : %v %+v, attendu %v", name, err, p, c.want)
		}
	}
}

// TestSearchSlower : le filtre choisit exactement les requêtes que les statistiques
// comptent comme lentes ; un WebSocket reste ouvert longtemps sans être lent.
func TestSearchSlower(t *testing.T) {
	l := start(t, temp(t), Options{})
	at := now.UnixMilli()
	fill(t, l,
		Request{At: at, Site: "a.fr", Status: 200, Duration: 1000},
		Request{At: at, Site: "a.fr", Status: 200, Duration: 1001},
		Request{At: at, Site: "a.fr", Status: 101, Duration: 9_000_000},
		Request{At: at, Site: "a.fr", Status: 200, Duration: -1},
		Request{At: at, Site: "a.fr", Status: 0, Duration: 6000},
	)
	for slower, want := range map[int64][]int64{0: {5, 4, 3, 2, 1}, 1000: {5, 2}, 5000: {5}, 30000: {}} {
		p, err := l.Search(t.Context(), Filter{Slower: slower})
		if err != nil || !reflect.DeepEqual(ids(p), want) {
			t.Errorf("%d ms : %v %+v, attendu %v", slower, err, p, want)
		}
	}
}

// TestSearchValues : une valeur gardée se retrouve, comme une valeur cachée.
func TestSearchValues(t *testing.T) {
	l := start(t, temp(t), Options{})
	fill(t, l, Request{At: 1, Path: "/x", Query: "id=12&p=a%20b", Cause: "refused"}, Request{At: 2, Path: "/x", Query: "id=…"}, Request{At: 3, Path: "/x", Query: "id=34"})
	for text, want := range map[string][]int64{"/x?id=12": {2, 1}, "id=34": {3, 2}, "a%20b": {1}} {
		p, err := l.Search(t.Context(), Filter{Text: text})
		if err != nil || !reflect.DeepEqual(ids(p), want) {
			t.Errorf("%s : %v %+v", text, err, p)
		}
	}
	if d, err := l.Get(t.Context(), 1); err != nil || d.Cause != "refused" {
		t.Error(d, err)
	}
}

// TestSearchMasked : quand les adresses sont abrégées, une adresse entière retrouve
// aussi son réseau.
func TestSearchMasked(t *testing.T) {
	l := start(t, temp(t), Options{})
	fill(t, l, Request{At: 1, IP: "203.0.113.0"}, Request{At: 2, IP: "203.0.113.7"}, Request{At: 3, IP: "203.0.113.8"})
	f := Filter{IP: netip.MustParsePrefix("203.0.113.7/32")}
	for masked, want := range map[bool][]int64{false: {2}, true: {2, 1}} {
		f.Masked = masked
		if p, err := l.Search(t.Context(), f); err != nil || !reflect.DeepEqual(ids(p), want) {
			t.Errorf("%t : %v %+v", masked, err, p)
		}
	}
}

// TestGet : le détail, avec les règles du pare-feu s'il y en a.
func TestGet(t *testing.T) {
	l := start(t, temp(t), Options{})
	rules := []waf.Rule{{ID: 942100, Message: "SQL", Target: "ARGS:q"}}
	err := l.store.save(t.Context(), batch{requests: []Request{{At: 1, Ref: "r"}, {At: 2}}, events: []event{{"r", 1, true, rules}}})
	if err != nil {
		t.Fatal(err)
	}
	if d, err := l.Get(t.Context(), 1); err != nil || d.Ref != "r" || !reflect.DeepEqual(d.Rules, rules) {
		t.Error(d, err)
	}
	if d, err := l.Get(t.Context(), 2); err != nil || d.At != 2 || d.Rules == nil || len(d.Rules) != 0 {
		t.Error(d, err)
	}
	if _, err := l.Get(t.Context(), 3); !errors.Is(err, store.ErrNotFound) {
		t.Error(err)
	}
}

// TestPages : ni doublon ni trou, même si des requêtes arrivent ou s'effacent entre
// deux pages.
func TestPages(t *testing.T) {
	l := start(t, temp(t), Options{})
	add := func(n int) {
		var rs []Request
		for range n {
			rs = append(rs, Request{At: now.UnixMilli(), Site: "a.fr"})
		}
		fill(t, l, rs...)
	}
	add(1000)
	var seen []int64
	f := Filter{}
	for range 100 {
		p, err := l.Search(t.Context(), f)
		if err != nil || len(p.Requests) > PageSize {
			t.Fatal(err)
		}
		seen = append(seen, ids(p)...)
		if f.Before = p.Next; f.Before == 0 {
			break
		}
		add(50)
		l.store.conn().Exec("DELETE FROM requests WHERE id IN (SELECT id FROM requests ORDER BY id LIMIT 30)")
	}
	for i, id := range seen {
		if id != int64(1000-i) {
			t.Fatalf("%d à la place %d", id, i)
		}
	}
	if len(seen) < 700 {
		t.Fatal(len(seen))
	}
}

// TestLive : seulement ce qui est arrivé depuis, même quand rien ne correspond.
func TestLive(t *testing.T) {
	l := start(t, temp(t), Options{})
	p, err := l.Search(t.Context(), Filter{})
	if err != nil || p.Last != 0 || p.Requests == nil {
		t.Fatal(p, err)
	}
	fill(t, l, Request{At: 1, Site: "a.fr"}, Request{At: 2, Site: "b.fr"})
	b := "b.fr"
	if p, err = l.Search(t.Context(), Filter{Live: true, After: p.Last, Site: &b}); err != nil || !reflect.DeepEqual(ids(p), []int64{2}) || p.Last != 2 {
		t.Fatal(p, err)
	}
	fill(t, l, Request{At: 3, Site: "a.fr"})
	if p, err = l.Search(t.Context(), Filter{Live: true, After: p.Last, Site: &b}); err != nil || len(p.Requests) != 0 || p.Last != 3 || p.Skipped {
		t.Fatal(p, err)
	}
	many := make([]Request, 5*PageSize)
	fill(t, l, many...)
	if p, err = l.Search(t.Context(), Filter{Live: true, After: p.Last}); err != nil || len(p.Requests) != PageSize || p.Requests[0].ID != p.Last || !p.Skipped {
		t.Fatal(len(p.Requests), p.Last, p.Skipped, err)
	}
	// Tout effacé entre-temps : les numéros continuent, le direct aussi.
	l.Clear(t.Context())
	fill(t, l, Request{At: 4})
	if p, err = l.Search(t.Context(), Filter{Live: true, After: p.Last}); err != nil || len(p.Requests) != 1 {
		t.Fatal(p, err)
	}
}

// TestSearchBudget : une recherche longue rend ce qu'elle a, et de quoi continuer.
func TestSearchBudget(t *testing.T) {
	l := start(t, temp(t), Options{})
	many := make([]Request, 60_000)
	for i := range many {
		many[i] = Request{At: int64(i), Site: "a.fr"}
	}
	many[0].Path = "/rare"
	fill(t, l, many...)
	l.budget = 0 // une seule fenêtre par recherche
	steps, f := 0, Filter{Text: "rare"}
	for {
		p, err := l.Search(t.Context(), f)
		if err != nil || steps > 100 {
			t.Fatal(err, steps)
		}
		if steps++; len(p.Requests) == 1 {
			break
		}
		if p.Next == 0 || (f.Before != 0 && p.Next >= f.Before) {
			t.Fatal("n'avance pas", p.Next)
		}
		f.Before = p.Next
	}
	if steps < 3 {
		t.Error("budget ignoré :", steps)
	}

	// Un visiteur parti n'est plus servi, et rend sa place.
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := l.Search(gone, Filter{}); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	// Au-delà de deux à la fois, on attend, puis on le dit.
	for range maxSearches {
		l.searches <- struct{}{}
	}
	if _, err := l.Search(t.Context(), Filter{}); !errors.Is(err, ErrBusy) {
		t.Error(err)
	}
	<-l.searches
	if _, err := l.Search(t.Context(), Filter{}); err != nil {
		t.Error(err)
	}
}

// TestStats : la somme des barres est le total, les heures vides sont là, les jours
// sont ceux du fuseau demandé.
func TestStats(t *testing.T) {
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Fatal(err)
	}
	// Le 25 octobre 2026 dure 25 heures à Paris.
	clock := time.Date(2026, 10, 26, 12, 30, 0, 0, paris)
	l := start(t, temp(t), Options{Now: func() time.Time { return clock }})
	send(l, "a.fr", host.LogStats, time.Date(2026, 10, 25, 0, 10, 0, 0, paris), 1)
	send(l, "a.fr", host.LogStats, time.Date(2026, 10, 25, 23, 50, 0, 0, paris), 2)
	send(l, "a.fr", host.LogStats, time.Date(2026, 10, 24, 23, 50, 0, 0, paris), 4)
	send(l, "b.fr", host.LogStats, clock, 8)
	send(l, "", host.LogStats, clock, 16)
	send(l, "a.fr", host.LogStats, time.Date(2026, 9, 1, 0, 0, 0, 0, paris), 32)
	send(l, "a.fr", host.LogStats, time.Date(2025, 10, 31, 23, 0, 0, 0, paris), 64)
	l.flush(t.Context())
	for _, c := range []struct {
		period string
		bars   int
		total  int64
		last   int64 // dernière barre
	}{{"24h", 24, 10, 8}, {"7d", 7, 15, 8}, {"30d", 30, 15, 8}, {"12m", 12, 47, 15}} {
		s, err := l.Stats(t.Context(), c.period, nil, paris)
		if err != nil || len(s.Bars) != c.bars || s.Total.Requests != c.total || s.Bars[c.bars-1].Requests != c.last || s.Others != 16 {
			t.Errorf("%s : %v %d barres, %+v", c.period, err, len(s.Bars), s.Total)
			continue
		}
		var sum int64
		for i, b := range s.Bars {
			sum += b.Requests
			if i > 0 && b.At <= s.Bars[i-1].At {
				t.Error("barres dans le désordre")
			}
		}
		if sum != c.total {
			t.Errorf("%s : somme %d", c.period, sum)
		}
	}
	s, _ := l.Stats(t.Context(), "7d", nil, paris)
	if day := s.Bars[5]; day.Requests != 3 || s.Bars[6].At-day.At != 25*3600 || s.Bars[4].Requests != 4 {
		t.Errorf("%+v", s.Bars[4:])
	}
	if len(s.Sites) != 2 || s.Sites[0].Site != "b.fr" || s.Sites[0].Requests != 8 || s.Sites[1].Requests != 7 {
		t.Errorf("%+v", s.Sites)
	}
	a, others := "a.fr", ""
	if s, _ = l.Stats(t.Context(), "7d", &a, paris); s.Total.Requests != 7 {
		t.Error(s.Total)
	}
	if s, _ = l.Stats(t.Context(), "7d", &others, paris); s.Total.Requests != 16 {
		t.Error(s.Total)
	}
	if _, err := l.Stats(t.Context(), "1y", nil, paris); !errors.Is(err, ErrPeriod) {
		t.Error(err)
	}
}

// TestCompared : la même durée une période plus tôt, en heures entières ; rien si les
// statistiques ne remontent pas jusque-là.
func TestCompared(t *testing.T) {
	clock := time.Date(2026, 6, 20, 12, 30, 0, 0, time.UTC)
	l := start(t, temp(t), Options{Now: func() time.Time { return clock }})
	at := func(d, h int) time.Time { return time.Date(2026, 6, d, h, 10, 0, 0, time.UTC) }
	send(l, "a.fr", host.LogStats, at(20, 12), 1)  // heure en cours : écartée
	send(l, "a.fr", host.LogStats, at(20, 11), 2)  // dernière heure entière
	send(l, "a.fr", host.LogStats, at(19, 13), 4)  // première
	send(l, "a.fr", host.LogStats, at(19, 12), 8)  // la veille de l'heure en cours : écartée
	send(l, "b.fr", host.LogStats, at(19, 11), 16) // dernière heure de la veille
	send(l, "a.fr", host.LogStats, at(18, 13), 32) // première heure de la veille
	send(l, "a.fr", host.LogStats, at(18, 12), 64) // avant
	send(l, "", host.LogStats, at(19, 11), 128)    // nom inconnu
	l.flush(t.Context())
	s, err := l.Stats(t.Context(), "24h", nil, time.UTC)
	if err != nil || s.Compared == nil || s.Compared.Current.Requests != 6 || s.Compared.Previous.Requests != 48 {
		t.Fatalf("%v %+v", err, s.Compared)
	}
	if s.Total.Requests != 7 || s.Others != 0 || len(s.Sites) != 1 {
		t.Errorf("la veille est comptée avec la période : %+v, %d, %+v", s.Total, s.Others, s.Sites)
	}
	if b := s.Sites[0].Bars; len(b) != 24 || b[0] != 4 || b[22] != 2 || b[23] != 1 {
		t.Error(b)
	}
	a := "a.fr"
	if s, _ = l.Stats(t.Context(), "24h", &a, time.UTC); s.Compared.Previous.Requests != 32 {
		t.Errorf("%+v", s.Compared)
	}
	for _, period := range []string{"7d", "30d", "12m"} {
		if s, _ = l.Stats(t.Context(), period, nil, time.UTC); s.Compared != nil {
			t.Errorf("%s : comparée sans données : %+v", period, s.Compared)
		}
	}
}

// TestTotals : classes, refus, octets et lenteur viennent des bonnes colonnes.
func TestTotals(t *testing.T) {
	l := start(t, temp(t), Options{Now: func() time.Time { return now }})
	c := &counts{}
	for _, r := range []Request{{Status: 0}, {Status: 101, Duration: 1e7}, {Status: 200, Duration: 1000, Sent: 5, Received: 2}, {Status: 200, Duration: 1001},
		{Status: 302, Refused: "access"}, {Status: 403, Refused: "crowdsec"}, {Status: 403, Refused: "waf"}, {Status: 502, Duration: 40000}} {
		c.add(r, r.Status == 200)
	}
	if err := l.store.save(t.Context(), batch{hours: map[hourKey]*counts{{now.Unix() / 3600 * 3600, "a.fr"}: c}}); err != nil {
		t.Fatal(err)
	}
	s, err := l.Stats(t.Context(), "24h", nil, time.UTC)
	want := Totals{Requests: 8, Gone: 1, Informational: 1, OK: 2, Redirects: 1, ClientErrors: 2, ServerErrors: 1,
		CrowdSec: 1, Access: 1, WAF: 1, Received: 2, Sent: 5, Slow: 2, Timed: 7, Lost: 2}
	if err != nil || s.Total != want {
		t.Fatalf("%v\n%+v\n%+v", err, s.Total, want)
	}
}

// TestTop : les dix premiers, noms inconnus à part.
func TestTop(t *testing.T) {
	l := start(t, temp(t), Options{Now: func() time.Time { return now }})
	at := now.UnixMilli()
	rs := []Request{{At: now.AddDate(0, 0, -2).UnixMilli(), Site: "a.fr", IP: "8.8.8.8", Path: "/vieux"}}
	for i := range 12 {
		for range i + 1 {
			rs = append(rs, Request{At: at, Site: "a.fr", IP: netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}).String(), Path: "/p", Status: 404, Agent: "x"})
		}
	}
	rs = append(rs, Request{At: at, Site: "b.fr", IP: "::1", Path: "/q", Status: 200}, Request{At: at, IP: "9.9.9.9", Path: "/robot", Status: 404})
	fill(t, l, rs...)
	top, err := l.Top(t.Context(), "24h", nil, time.UTC)
	if err != nil || len(top.IPs) != 10 || top.IPs[0] != (Count{Name: "10.0.0.11", Requests: 12}) || !reflect.DeepEqual(top.Paths, []Count{{Name: "/p", Requests: 78}, {Name: "/q", Requests: 1}}) ||
		!reflect.DeepEqual(top.NotFound, []Count{{Name: "/p", Requests: 78}}) || !reflect.DeepEqual(top.Agents, []Count{{Name: "x", Requests: 78}}) {
		t.Fatalf("%v %+v", err, top)
	}
	b := "b.fr"
	if top, err = l.Top(t.Context(), "7d", &b, time.UTC); err != nil || len(top.IPs) != 1 || len(top.NotFound) != 0 || top.NotFound == nil {
		t.Fatalf("%v %+v", err, top)
	}
}

// TestCountries : le pays accompagne chaque requête, se cherche et se classe. Une
// adresse locale n'en a pas, et reste comptée.
func TestCountries(t *testing.T) {
	l := start(t, temp(t), Options{Now: func() time.Time { return now }})
	at := now.UnixMilli()
	fill(t, l,
		Request{At: at, Site: "a.fr", IP: "8.8.8.8"},
		Request{At: at, Site: "a.fr", IP: "193.0.6.139"},
		Request{At: at, Site: "a.fr", IP: "8.8.8.0"}, // fin effacée
		Request{At: at, Site: "a.fr", IP: "192.168.1.2"},
		Request{At: at, Site: "b.fr", IP: "2001:4860:4860::8888"},
	)
	for country, want := range map[string][]int64{"": {5, 4, 3, 2, 1}, "US": {5, 3, 1}, "NL": {2}, "FR": {}, NoCountry: {4}} {
		p, err := l.Search(t.Context(), Filter{Country: country})
		if err != nil || !reflect.DeepEqual(ids(p), want) {
			t.Errorf("%q : %v %+v, attendu %v", country, err, p, want)
		}
	}
	if d, err := l.Get(t.Context(), 2); err != nil || d.Country != "NL" {
		t.Error(d, err)
	}
	top, err := l.Top(t.Context(), "24h", nil, time.UTC)
	if err != nil || !reflect.DeepEqual(top.Countries, []Count{{Name: "US", Requests: 3}, {Name: "", Requests: 1}, {Name: "NL", Requests: 1}}) {
		t.Error(top.Countries, err)
	}
	if len(top.IPs) != 5 || top.IPs[1] != (Count{Name: "193.0.6.139", Requests: 1, Country: "NL"}) {
		t.Error(top.IPs)
	}
	site := "c.fr"
	if top, err = l.Top(t.Context(), "24h", &site, time.UTC); err != nil || top.Countries == nil || len(top.Countries) != 0 {
		t.Error(top, err)
	}
}

// TestSearchSpeed mesure les recherches les plus longues sur une base au maximum,
// avec BENCH=1 seulement.
func TestSearchSpeed(t *testing.T) {
	if os.Getenv("BENCH") == "" {
		t.Skip("mesure : BENCH=1")
	}
	l := start(t, temp(t), Options{Now: func() time.Time { return now }})
	l.budget = time.Minute
	const total, size = 1_500_000, 50_000
	for i := range total / size {
		rs := make([]Request, size)
		for j := range rs {
			n := i*size + j
			rs[j] = Request{At: now.UnixMilli() - int64(total-n)*1000, Site: "a.fr", Host: "a.fr", IP: netip.AddrFrom4([4]byte{10, byte(n % 251), byte(n % 241), 1}).String(),
				Method: "GET", Path: fmt.Sprintf("/articles/%d/voir", n%20011), Status: 200 + 204*(n%7/6), Agent: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", Proto: "HTTP/2.0"}
		}
		fill(t, l, rs...)
	}
	size64, _, _ := l.store.size(t.Context())
	t.Logf("%d requêtes, %d Mio", total, size64>>20)
	measure := func(name string, f func() error) {
		start := time.Now()
		err := f()
		t.Logf("%s : %v %v", name, time.Since(start).Round(time.Millisecond), err)
	}
	for name, f := range map[string]Filter{"texte absent": {Text: "introuvable"}, "adresse absente": {IP: netip.MustParsePrefix("192.0.2.1/32")},
		"pays absent": {Country: "FR"}, "réseau absent": {IP: netip.MustParsePrefix("192.0.2.0/24")}, "première page": {}, "une heure ancienne": {From: now.UnixMilli() - 15*86400_000, To: now.UnixMilli() - 15*86400_000 + 3600_000}} {
		measure(name, func() error { _, err := l.Search(t.Context(), f); return err })
	}
	measure("classements 12 mois", func() error { _, err := l.Top(t.Context(), "12m", nil, time.UTC); return err })
	measure("état", func() error { _, err := l.Status(t.Context()); return err })
	measure("tout effacer", func() error { return l.Clear(t.Context()) })
}
