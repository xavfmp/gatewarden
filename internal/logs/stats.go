package logs

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"gatewarden/internal/geoip"
)

// topSize est la longueur des classements.
const topSize = 10

// topBudget borne le calcul des classements.
const topBudget = 30 * time.Second

// ErrPeriod : période inconnue.
var ErrPeriod = errors.New("période inconnue")

// Totals compte des requêtes.
type Totals struct {
	Requests      int64 `json:"requests"`
	Gone          int64 `json:"gone"`          // visiteur parti avant la réponse
	Informational int64 `json:"informational"` // 1xx : connexions WebSocket
	OK            int64 `json:"ok"`            // 2xx
	Redirects     int64 `json:"redirects"`     // 3xx
	ClientErrors  int64 `json:"clientErrors"`  // 4xx
	ServerErrors  int64 `json:"serverErrors"`  // 5xx
	CrowdSec      int64 `json:"crowdsec"`      // refusées par CrowdSec
	Access        int64 `json:"access"`        // refusées par le contrôle d'accès
	WAF           int64 `json:"waf"`           // refusées par le pare-feu
	Received      int64 `json:"received"`      // octets
	Sent          int64 `json:"sent"`          // octets
	Slow          int64 `json:"slow"`          // plus d'une seconde
	Timed         int64 `json:"timed"`         // celles dont la durée compte : sans les WebSocket
	Lost          int64 `json:"lost"`          // comptées, mais sans détail
}

// totals résume c.
func (c *counts) totals() Totals {
	t := Totals{Requests: c.total(), Gone: c.Status[0], Informational: c.Status[1], OK: c.Status[2], Redirects: c.Status[3],
		ClientErrors: c.Status[4], ServerErrors: c.Status[5], CrowdSec: c.Refused[0], Access: c.Refused[1], WAF: c.Refused[2],
		Received: c.Received, Sent: c.Sent, Lost: c.Lost}
	for i, n := range c.Durations {
		t.Timed += n
		if i >= 3 { // au-delà d'une seconde, voir durationLimits
			t.Slow += n
		}
	}
	return t
}

// Bar est une barre des graphiques.
type Bar struct {
	At int64 `json:"at"` // début, secondes Unix
	Totals
}

// SiteTotals compte les requêtes d'un site.
type SiteTotals struct {
	Site string  `json:"site"`
	Bars []int64 `json:"bars"` // requêtes de chaque barre
	Totals
}

// Comparison met une période en regard de la précédente, sur la même durée : les heures
// entières seulement, l'heure en cours fausserait la comparaison.
type Comparison struct {
	Current  Totals `json:"current"`
	Previous Totals `json:"previous"`
}

// Stats résume une période.
type Stats struct {
	Bars   []Bar        `json:"bars"`
	Total  Totals       `json:"total"`  // somme des barres
	Sites  []SiteTotals `json:"sites"`  // le plus demandé d'abord, si tous les sites sont demandés
	Others int64        `json:"others"` // requêtes vers des noms inconnus, hors total
	// nil si ce qui est gardé ne remonte pas assez loin
	Compared *Comparison `json:"compared"`
}

// starts renvoie le début de chaque barre de period, l'heure ou le jour de now
// compris, dans le fuseau loc.
func starts(period string, now time.Time, loc *time.Location) ([]time.Time, error) {
	now = now.In(loc)
	y, m, d := now.Date()
	var out []time.Time
	days := map[string]int{"7d": 7, "30d": 30}[period]
	switch {
	case period == "24h":
		hour := time.Unix(now.Unix()/3600*3600, 0)
		for i := range 24 {
			out = append(out, hour.Add(time.Duration(i-23)*time.Hour))
		}
	case days > 0:
		for i := range days {
			out = append(out, time.Date(y, m, d+i-days+1, 0, 0, 0, 0, loc))
		}
	case period == "12m":
		for i := range 12 {
			out = append(out, time.Date(y, m+time.Month(i-11), 1, 0, 0, 0, 0, loc))
		}
	default:
		return nil, ErrPeriod
	}
	return out, nil
}

// before renvoie la date d'une période plus tôt. ok est faux pour 12 mois : les
// statistiques ne sont pas gardées deux ans.
func before(period string, t time.Time) (earlier time.Time, ok bool) {
	days := map[string]int{"24h": 1, "7d": 7, "30d": 30}[period]
	if period == "24h" {
		return t.Add(-24 * time.Hour), true
	}
	return t.AddDate(0, 0, -days), days > 0
}

// Stats résume period pour site, ou pour tous si nil. Les noms inconnus sont comptés
// à part. Les heures sont celles d'UTC : dans un fuseau décalé d'une demi-heure, un
// jour commence à une demi-heure près.
func (l *Service) Stats(ctx context.Context, period string, site *string, loc *time.Location) (Stats, error) {
	begins, err := starts(period, l.options.Now(), loc)
	if err != nil {
		return Stats{}, err
	}
	out := Stats{Bars: make([]Bar, len(begins)), Sites: []SiteTotals{}}
	bars := make([]counts, len(begins))
	type perSite struct {
		counts
		bars []int64
	}
	sites := map[string]*perSite{}
	var total, current, previous counts
	db := l.store.conn()
	thisHour := time.Unix(l.options.Now().Unix()/3600*3600, 0).In(loc)
	from, compared := before(period, begins[0])
	until, _ := before(period, thisHour)
	if compared {
		var oldest sql.NullInt64
		if err := db.QueryRowContext(ctx, "SELECT min(hour) FROM hourly").Scan(&oldest); err != nil {
			l.checkRead(db, err)
			return Stats{}, err
		}
		compared = oldest.Valid && oldest.Int64 <= from.Unix()
	}
	if !compared {
		from = begins[0]
	}
	rows, err := db.QueryContext(ctx, "SELECT hour, site, "+strings.Join(hourColumns, ", ")+" FROM hourly WHERE hour >= ?", from.Unix())
	if err != nil {
		l.checkRead(db, err)
		return Stats{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var key hourKey
		var c counts
		if err := rows.Scan(append([]any{&key.hour, &key.site}, c.fields()...)...); err != nil {
			return Stats{}, err
		}
		earlier := key.hour < begins[0].Unix()
		if key.site == "" && !earlier {
			out.Others += c.total()
		}
		if site == nil && key.site == "" || site != nil && key.site != *site {
			continue
		}
		if earlier {
			if key.hour < until.Unix() {
				previous.merge(&c)
			}
			continue
		}
		if key.hour < thisHour.Unix() {
			current.merge(&c)
		}
		// La dernière barre commencée avant cette heure.
		i := sort.Search(len(begins), func(i int) bool { return begins[i].Unix() > key.hour }) - 1
		bars[i].merge(&c)
		total.merge(&c)
		if sites[key.site] == nil {
			sites[key.site] = &perSite{bars: make([]int64, len(begins))}
		}
		sites[key.site].merge(&c)
		sites[key.site].bars[i] += c.total()
	}
	if err := rows.Err(); err != nil {
		return Stats{}, err
	}
	for i := range bars {
		out.Bars[i] = Bar{begins[i].Unix(), bars[i].totals()}
	}
	out.Total = total.totals()
	if compared {
		out.Compared = &Comparison{current.totals(), previous.totals()}
	}
	if site == nil {
		for name, c := range sites {
			out.Sites = append(out.Sites, SiteTotals{name, c.bars, c.totals()})
		}
		slices.SortFunc(out.Sites, func(a, b SiteTotals) int {
			return cmp.Or(cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.Site, b.Site))
		})
	}
	return out, nil
}

// Count est une ligne d'un classement.
type Count struct {
	Name     string `json:"name"`
	Requests int64  `json:"requests"`
	Country  string `json:"country,omitempty"` // pays d'une adresse
}

// Top sont les classements qui viennent du détail des requêtes : ils ne portent que
// sur ce qui est encore gardé.
type Top struct {
	IPs       []Count `json:"ips"`
	Countries []Count `json:"countries"` // codes à deux lettres ; vide : inconnu
	Paths     []Count `json:"paths"`
	NotFound  []Count `json:"notFound"` // chemins qui ont répondu 404
	Agents    []Count `json:"agents"`
	Since     int64   `json:"since"` // plus ancienne requête gardée, millisecondes Unix ; 0 : aucune
}

// Top classe les requêtes de period pour site, ou pour tous les sites si nil.
func (l *Service) Top(ctx context.Context, period string, site *string, loc *time.Location) (out Top, err error) {
	begins, err := starts(period, l.options.Now(), loc)
	if err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, topBudget)
	defer cancel()
	release, err := l.acquire(ctx)
	if err != nil {
		return out, err
	}
	defer release()
	db := l.store.conn()
	last, err := lastID(ctx, db)
	if err != nil {
		return out, err
	}
	low, err := firstID(ctx, db, begins[0].Add(-clockSlack), last)
	if err != nil {
		return out, err
	}
	where, args := "id >= ? AND +at >= ? AND site <> ''", []any{low, begins[0].UnixMilli()}
	if site != nil {
		where, args = "id >= ? AND +at >= ? AND site = ?", append(args, *site)
	}
	if out.IPs, out.Countries, err = topAddresses(ctx, db, where+" AND ip <> ''", args); err != nil {
		l.checkRead(db, err)
		return out, err
	}
	for _, x := range []struct {
		column, extra string
		into          *[]Count
	}{{"path", "", &out.Paths}, {"path", " AND status = 404", &out.NotFound}, {"agent", "", &out.Agents}} {
		if *x.into, err = topOf(ctx, db, x.column, where+x.extra+" AND "+x.column+" <> ''", args); err != nil {
			l.checkRead(db, err)
			return out, err
		}
	}
	out.Since, err = l.store.oldest(ctx)
	return out, err
}

// topAddresses renvoie les adresses et les pays les plus fréquents, en une seule
// lecture : le pays n'est cherché qu'une fois par adresse.
func topAddresses(ctx context.Context, db *sql.DB, where string, args []any) (ips, countries []Count, err error) {
	rows, err := db.QueryContext(ctx, "SELECT ip, count(*) AS n FROM requests WHERE "+where+" GROUP BY 1 ORDER BY n DESC, 1", args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	ips, countries = []Count{}, []Count{}
	sums := map[string]int64{}
	for rows.Next() {
		var c Count
		if err := rows.Scan(&c.Name, &c.Requests); err != nil {
			return nil, nil, err
		}
		c.Country = geoip.Country(c.Name)
		sums[c.Country] += c.Requests
		if len(ips) < topSize {
			ips = append(ips, c)
		}
	}
	for code, n := range sums {
		countries = append(countries, Count{Name: code, Requests: n})
	}
	slices.SortFunc(countries, func(a, b Count) int {
		return cmp.Or(cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.Name, b.Name))
	})
	return ips, countries[:min(len(countries), topSize)], rows.Err()
}

// topOf compte les valeurs de column et renvoie les plus fréquentes.
func topOf(ctx context.Context, db *sql.DB, column, where string, args []any) ([]Count, error) {
	rows, err := db.QueryContext(ctx, "SELECT "+column+", count(*) AS n FROM requests WHERE "+where+
		" GROUP BY 1 ORDER BY n DESC, 1 LIMIT ?", append(slices.Clone(args), topSize)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Count{}
	for rows.Next() {
		var c Count
		if err := rows.Scan(&c.Name, &c.Requests); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
