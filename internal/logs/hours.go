package logs

import (
	"strings"

	"gatewarden/internal/host"
)

// hourKey désigne une ligne de statistiques.
type hourKey struct {
	hour int64 // début de l'heure, secondes Unix
	site string
}

// counts compte les requêtes d'un site. Status, Refused et Durations suivent
// l'ordre des colonnes de la table hourly.
type counts struct {
	Status    [6]int64 // sans réponse, 1xx, 2xx, 3xx, 4xx, 5xx
	Refused   [3]int64 // crowdsec, access, waf
	Received  int64
	Sent      int64
	Durations [6]int64 // jusqu'à 50 ms, 200 ms, 1 s, 5 s, 30 s, et au-delà
	Lost      int64    // requêtes dont le détail manque
}

// durationLimits sont les bornes de Durations, en millisecondes.
var durationLimits = [5]int64{50, 200, 1000, 5000, 30000}

// refusers sont les protections, dans l'ordre de Refused.
var refusers = [3]string{"crowdsec", "access", "waf"}

// hourColumns sont les colonnes comptées de la table hourly, dans l'ordre de fields.
var hourColumns = []string{"status_none", "status_1xx", "status_2xx", "status_3xx", "status_4xx", "status_5xx",
	"refused_crowdsec", "refused_access", "refused_waf", "received", "sent",
	"under_50ms", "under_200ms", "under_1s", "under_5s", "under_30s", "longer", "lost"}

// upsertHour ajoute des nombres à une ligne de statistiques.
var upsertHour = func() string {
	var sums []string
	for _, c := range hourColumns {
		sums = append(sums, c+"="+c+"+excluded."+c)
	}
	return "INSERT INTO hourly (hour, site, " + strings.Join(hourColumns, ", ") + ") VALUES (?,?" + strings.Repeat(",?", len(hourColumns)) +
		") ON CONFLICT (hour, site) DO UPDATE SET " + strings.Join(sums, ", ")
}()

// fields renvoie l'adresse de chaque nombre, dans l'ordre de hourColumns.
func (c *counts) fields() []any {
	var out []any
	add := func(list []int64) {
		for i := range list {
			out = append(out, &list[i])
		}
	}
	add(c.Status[:])
	add(c.Refused[:])
	out = append(out, &c.Received, &c.Sent)
	add(c.Durations[:])
	return append(out, &c.Lost)
}

// values renvoie chaque nombre, dans l'ordre de hourColumns.
func (c *counts) values() []any {
	out := c.fields()
	for i, p := range out {
		out[i] = *p.(*int64)
	}
	return out
}

// add compte r ; lost dit que son détail ne sera pas gardé, faute de place.
func (c *counts) add(r Request, lost bool) {
	class := r.Status / 100
	if class < 0 || class > 5 {
		class = 0
	}
	c.Status[class]++
	for i, name := range refusers {
		if r.Refused == name {
			c.Refused[i]++
		}
	}
	c.Received += r.Received
	c.Sent += r.Sent
	if class != 1 && r.Duration >= 0 { // un WebSocket dure des heures sans être lent
		slot := 0
		for slot < len(durationLimits) && r.Duration > durationLimits[slot] {
			slot++
		}
		c.Durations[slot]++
	}
	if lost {
		c.Lost++
	}
}

// merge ajoute les nombres de other.
func (c *counts) merge(other *counts) {
	mine, theirs := c.fields(), other.fields()
	for i := range mine {
		*mine[i].(*int64) += *theirs[i].(*int64)
	}
}

// total renvoie le nombre de requêtes.
func (c *counts) total() (n int64) {
	for _, v := range c.Status {
		n += v
	}
	return n
}

// keepsDetail dit si le détail d'une requête de ce niveau est gardé.
func keepsDetail(level host.LogLevel) bool { return level == host.LogFull }
