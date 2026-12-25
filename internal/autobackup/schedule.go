// Package autobackup fait chaque jour une sauvegarde chiffrée, la relit, et la range hors
// de la machine.
//
// Le calendrier (schedule.go) et le tri des anciennes copies (keep.go) sont de simples
// calculs. Une destination (destination.go) sait écrire, lister, lire et effacer. Le
// service (service.go) les enchaîne.
package autobackup

import "time"

// Due dit s'il est temps de sauvegarder : last, la dernière réussite, est d'avant le
// dernier passage à l'heure hour. Une réussite datée de plus d'un jour dans le futur a été
// notée par une horloge fausse : elle ne compte pas.
func Due(now, last time.Time, hour int, loc *time.Location) bool {
	if last.After(now.Add(24 * time.Hour)) {
		return true
	}
	return last.Before(passed(now, hour, loc))
}

// passed renvoie le dernier passage à l'heure hour. Une heure que le changement d'heure
// saute est prise juste avant ou juste après.
func passed(now time.Time, hour int, loc *time.Location) time.Time {
	y, m, d := now.In(loc).Date()
	at := time.Date(y, m, d, hour, 0, 0, 0, loc)
	if at.After(now) {
		at = time.Date(y, m, d-1, hour, 0, 0, 0, loc)
	}
	return at
}

// Next renvoie le prochain passage à l'heure hour.
func Next(now time.Time, hour int, loc *time.Location) time.Time {
	y, m, d := now.In(loc).Date()
	at := time.Date(y, m, d, hour, 0, 0, 0, loc)
	if !at.After(now) {
		at = time.Date(y, m, d+1, hour, 0, 0, 0, loc)
	}
	return at
}
