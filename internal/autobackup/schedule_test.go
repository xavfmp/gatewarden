package autobackup

import (
	"slices"
	"testing"
	"time"

	"gatewarden/internal/store"
)

func paris(t *testing.T) *time.Location {
	loc, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

// TestDue : une fois par jour, rattrapée après un arrêt, sans doublon.
func TestDue(t *testing.T) {
	loc := paris(t)
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		now, last string
		want      bool
	}{
		{"2026-12-25 02:59", "2026-12-24 03:00", false},
		{"2026-12-25 03:00", "2026-12-24 03:01", true},
		{"2026-12-25 03:01", "2026-12-25 03:00", false},
		{"2026-12-25 23:00", "2026-12-25 03:00", false},
		{"2026-12-28 14:00", "2026-12-25 03:00", true},  // éteinte trois jours
		{"2025-12-25 14:00", "2026-12-25 03:00", true},  // date du futur
		{"2026-12-25 02:30", "2026-12-25 03:10", false}, // horloge reculée d'une heure
	} {
		if got := Due(at(c.now), at(c.last), 3, loc); got != c.want {
			t.Errorf("%s après %s : %v", c.now, c.last, got)
		}
	}
	if !Due(time.Now(), time.Time{}, 3, loc) {
		t.Error("jamais faite")
	}
	// Une année minute par minute, changements d'heure compris : une par jour, ni plus ni moins.
	for _, hour := range []int{0, 2, 3} {
		last, count := at("2026-01-01 12:00"), 0
		for now := last; now.Before(at("2027-01-01 12:00")); now = now.Add(time.Minute) {
			if Due(now, last, hour, loc) {
				if next := Next(now.Add(-time.Minute), hour, loc); !next.Equal(now) {
					t.Fatal(next, now)
				}
				last = now
				count++
			}
		}
		if count != 365 {
			t.Errorf("%d h : %d", hour, count)
		}
	}
}

// TestExpired : 17 copies au plus, jamais celles d'un autre, jamais la dernière.
func TestExpired(t *testing.T) {
	const id = "0123abcd"
	keep := store.BackupKeep{Days: 7, Weeks: 4, Months: 6}
	now := time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC)
	var names []string
	for day := range 400 { // triées chaque jour, comme en vrai
		at := now.AddDate(0, 0, day-399)
		names = append(names, Name(id, at))
		for _, name := range Expired(names, id, keep, at) {
			names = slices.DeleteFunc(names, func(n string) bool { return n == name })
		}
		if len(names) > 17 || !slices.Contains(names, Name(id, at)) {
			t.Fatal(day, names)
		}
	}
	if len(names) < 13 || !slices.Contains(names, "gatewarden-0123abcd-2026-07-31-020000.age") {
		t.Fatal(names)
	}
	for i := range 7 {
		if !slices.Contains(names, Name(id, now.AddDate(0, 0, -i))) {
			t.Error("jour manquant", i)
		}
	}

	others := []string{Name("ffffffff", now.AddDate(-3, 0, 0)), Name(id, now.AddDate(0, 0, 9)), "gatewarden-2026-01-01-0300.age", "photo.jpg",
		Name(id, now.AddDate(-1, 0, 0)) + ".tmp", "x/" + Name(id, now.AddDate(-1, 0, 0)), ""}
	old := []string{Name(id, now.AddDate(0, 0, -900)), Name(id, now.AddDate(0, 0, -901))}
	if got := Expired(append(others, old...), id, store.BackupKeep{}, now); !slices.Equal(got, old[1:]) {
		t.Fatal(got)
	}
	if got := Expired(old, id, store.BackupKeep{All: true}, now); got != nil {
		t.Fatal(got)
	}
	// Trois copies le même jour : la dernière.
	same := []string{Name(id, now), Name(id, now.Add(time.Hour)), Name(id, now.Add(2*time.Hour))}
	if got := Expired(same, id, keep, now.Add(3*time.Hour)); len(got) != 2 || slices.Contains(got, same[2]) {
		t.Fatal(got)
	}
	if !abandoned(Name(id, now)+".tmp", id) || abandoned(Name("ffffffff", now)+".tmp", id) || abandoned("x.tmp", id) {
		t.Fatal("envois interrompus")
	}
}
