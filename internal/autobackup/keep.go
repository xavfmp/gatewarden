package autobackup

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"gatewarden/internal/store"
)

const (
	stamp  = "2006-01-02-150405" // UTC : l'ordre des noms est celui du temps
	prefix = "gatewarden-"       // début de tout ce que Gatewarden écrit
	suffix = ".age"
	// unfinished termine le nom d'un envoi en cours. Pas « .part » : Nextcloud le refuse.
	unfinished = ".tmp"
)

var nameRE = regexp.MustCompile(`^gatewarden-([0-9a-f]{8})-(\d{4}-\d\d-\d\d-\d{6})\.age$`)

// Name est le nom de la copie faite à at par l'installation id.
func Name(id string, at time.Time) string {
	return prefix + id + "-" + at.UTC().Format(stamp) + suffix
}

// parse renvoie la date de name, si c'est une copie complète de l'installation id.
func parse(name, id string) (time.Time, bool) {
	m := nameRE.FindStringSubmatch(name)
	if m == nil || m[1] != id {
		return time.Time{}, false
	}
	at, err := time.Parse(stamp, m[2])
	return at, err == nil
}

// Owned dit si name est une copie complète de l'installation id.
func Owned(name, id string) bool { _, ok := parse(name, id); return ok }

// abandoned dit si name est un envoi interrompu de l'installation id.
func abandoned(name, id string) bool {
	whole, cut := strings.CutSuffix(name, unfinished)
	return cut && Owned(whole, id)
}

// Expired renvoie, parmi names, les copies de l'installation id à effacer. Jours, semaines
// et mois sont ceux qui ont une copie : une longue interruption n'en fait perdre aucune.
// La plus récente reste toujours. Un nom daté du futur, écrit par une horloge fausse, est
// laissé de côté.
func Expired(names []string, id string, k store.BackupKeep, now time.Time) []string {
	if k.All {
		return nil
	}
	type copied struct {
		name string
		at   time.Time
	}
	var list []copied
	for _, name := range names {
		if at, ok := parse(name, id); ok && !at.After(now) {
			list = append(list, copied{name, at})
		}
	}
	slices.SortFunc(list, func(a, b copied) int { return b.at.Compare(a.at) }) // la plus récente d'abord
	keep := map[string]bool{}
	for _, rule := range []struct {
		n      int
		period func(time.Time) any
	}{
		{1, func(at time.Time) any { return at }},
		{k.Days, func(at time.Time) any { return at.Format(time.DateOnly) }},
		{k.Weeks, func(at time.Time) any { y, w := at.ISOWeek(); return [2]int{y, w} }},
		{k.Months, func(at time.Time) any { return at.Format("2006-01") }},
	} {
		seen := map[any]bool{}
		for _, c := range list {
			p := rule.period(c.at)
			if len(seen) >= rule.n {
				break
			}
			if !seen[p] {
				seen[p], keep[c.name] = true, true
			}
		}
	}
	var out []string
	for _, c := range list {
		if !keep[c.name] {
			out = append(out, c.name)
		}
	}
	return out
}
