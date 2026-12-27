package logs

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gatewarden/internal/host"
	"gatewarden/internal/store"
	"gatewarden/internal/waf"
)

// roomy sont des réglages qui n'effacent rien.
var roomy = store.LogSettings{Days: 395, SizeMiB: 1000}

// start lance un service sur une base neuve, ou celle de path.
func start(t testing.TB, path string, o Options) *Service {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if o.Settings.Days == 0 {
		o.Settings = roomy
	}
	l := New(s, o)
	t.Cleanup(func() { l.Close() })
	return l
}

// temp renvoie le chemin d'une base neuve.
func temp(t testing.TB) string { return filepath.Join(t.TempDir(), "logs.db") }

// now est l'heure des lignes de test.
var now = time.Now()

// send écrit n requêtes de site, à l'instant at.
func send(l *Service, site string, level host.LogLevel, at time.Time, n int) {
	line := append(caddyLine(func(line, q map[string]any) {
		line["ts"], line["gw_site"], line["gw_log"], q["host"] = float64(at.UnixMilli())/1000, site, level, site
	}), '\n')
	for range n {
		l.Write(line)
	}
}

// number lit un nombre dans la base.
func number(t testing.TB, s *Store, query string, args ...any) (n int64) {
	t.Helper()
	if err := s.conn().QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

const (
	countRequests = "SELECT count(*) FROM requests"
	countHourly   = "SELECT coalesce(sum(status_none+status_1xx+status_2xx+status_3xx+status_4xx+status_5xx), 0) FROM hourly"
)

// eventually attend que ok soit vrai.
func eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("trop long :", what)
}

// TestLevels : complet, statistiques seules, et adresses masquées.
func TestLevels(t *testing.T) {
	var other bytes.Buffer
	l := start(t, temp(t), Options{Other: &other})
	send(l, "a.fr", host.LogFull, now, 3)
	send(l, "b.fr", host.LogStats, now, 2)
	l.Configure(store.LogSettings{Days: 30, SizeMiB: 500, MaskIP: true})
	send(l, "c.fr", host.LogFull, now, 1)
	l.Write([]byte("un message de Caddy\n{\"logger\":\"tls\"}\n"))
	l.Write(append(caddyLine(func(l, q map[string]any) { delete(l, "gw_site"); q["uri"] = acmePath + "x" }), '\n'))
	if err := l.flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := number(t, l.store, countRequests); n != 4 {
		t.Error(n)
	}
	if n := number(t, l.store, countHourly); n != 6 {
		t.Error(n)
	}
	if n := number(t, l.store, "SELECT count(*) FROM requests WHERE ip='203.0.113.0' AND site='c.fr'"); n != 1 {
		t.Error("adresse non masquée")
	}
	// Tout le reste continue vers les journaux du conteneur.
	if other.String() != "un message de Caddy\n{\"logger\":\"tls\"}\n" {
		t.Errorf("%q", other.String())
	}
}

// TestNeverBlocks : base bloquée, la lecture ne ralentit pas ; des détails sont
// perdus et comptés, les statistiques restent justes.
func TestNeverBlocks(t *testing.T) {
	t.Parallel()
	path := temp(t)
	l := start(t, path, Options{})
	lock, err := l.store.conn().BeginTx(t.Context(), nil) // tient le verrou d'écriture
	if err != nil {
		t.Fatal(err)
	}
	const sent = 3 * maxQueue
	worst := time.Duration(0)
	for range sent / 100 {
		start := time.Now()
		send(l, "a.fr", host.LogFull, now, 100)
		worst = max(worst, time.Since(start))
	}
	if worst > 200*time.Millisecond { // 100 lignes, machine chargée comprise
		t.Errorf("100 lignes en %v", worst)
	}
	status, err := l.Status(t.Context())
	if err != nil || status.Lost != sent-maxQueue {
		t.Errorf("%+v %v", status, err)
	}
	time.Sleep(6 * time.Second) // au-delà de l'attente de SQLite : l'écriture échoue une fois
	lock.Rollback()
	eventually(t, "écriture", func() bool { return number(t, l.store, countRequests) == maxQueue })
	if err := l.flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := number(t, l.store, countHourly); n != sent {
		t.Errorf("%d comptées", n)
	}
	if status, _ = l.Status(t.Context()); status.Lost != sent-maxQueue || status.Failing {
		t.Errorf("%+v", status)
	}
}

// TestShutdown : un arrêt n'oublie rien, une reprise ne compte rien deux fois.
func TestShutdown(t *testing.T) {
	t.Parallel()
	path := temp(t)
	for round := int64(1); round <= 3; round++ {
		l := start(t, path, Options{})
		send(l, "a.fr", host.LogFull, now, 2500)
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if a, b := number(t, s, countRequests), number(t, s, countHourly); a != 2500*round || b != a {
			t.Fatal(a, b)
		}
		s.Close()
	}
	// Sans arrêt : tout est écrit aussi, chaque seconde ; une machine chargée peut tarder.
	l := start(t, path, Options{})
	send(l, "a.fr", host.LogFull, now, 10)
	var n int64
	for deadline := time.Now().Add(15 * time.Second); n != 7510 && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
		n = number(t, l.store, countRequests)
	}
	if n != 7510 {
		t.Fatal(n)
	}
}

// TestFailedWrite : un lot refusé est repris en entier, une seule fois.
func TestFailedWrite(t *testing.T) {
	l := start(t, temp(t), Options{})
	if _, err := l.store.conn().Exec("ALTER TABLE hourly RENAME TO ailleurs"); err != nil {
		t.Fatal(err)
	}
	send(l, "a.fr", host.LogFull, now, 50)
	if l.flush(t.Context()) == nil || number(t, l.store, countRequests) != 0 {
		t.Fatal("détail écrit sans les statistiques")
	}
	if _, err := l.store.conn().Exec("ALTER TABLE ailleurs RENAME TO hourly"); err != nil {
		t.Fatal(err)
	}
	send(l, "a.fr", host.LogFull, now, 1)
	if err := l.flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a, b := number(t, l.store, countRequests), number(t, l.store, countHourly); a != 51 || b != 51 {
		t.Fatal(a, b)
	}
}

// TestRetention : l'âge d'abord, puis la place, qui est rendue au disque.
func TestRetention(t *testing.T) {
	t.Parallel()
	path := temp(t)
	l := start(t, path, Options{})
	send(l, "a.fr", host.LogFull, now.AddDate(0, 0, -31), 4000)
	send(l, "a.fr", host.LogFull, now.AddDate(0, 0, -29), 4000)
	l.flush(t.Context())
	l.Configure(store.LogSettings{Days: 30, SizeMiB: 500})
	eventually(t, "effacement par âge", func() bool { return number(t, l.store, countRequests) == 4000 })

	pad := strings.Repeat("x", 250)
	for range 8 { // environ 40 Mio
		var b batch
		for i := range 10_000 {
			b.requests = append(b.requests, Request{At: now.UnixMilli() + int64(i), Site: "b.fr", Agent: pad, Path: "/" + pad})
		}
		b.events = append(b.events, event{ref: fmt.Sprint(len(b.requests)), at: now.UnixMilli()})
		if err := l.store.save(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	before, _, _ := l.store.size(t.Context())
	l.Configure(store.LogSettings{Days: 30, SizeMiB: 20})
	eventually(t, "effacement par taille", func() bool { used, _, _ := l.store.size(t.Context()); return used <= 20<<20 })
	if n := number(t, l.store, "SELECT count(*) FROM requests WHERE site='a.fr'"); n != 0 {
		t.Error("les plus anciennes sont restées :", n)
	}
	if n := number(t, l.store, countRequests); n < 10_000 {
		t.Error("trop effacé :", n)
	}
	if n := number(t, l.store, countHourly); n != 8000 {
		t.Error("statistiques touchées :", n)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() > 24<<20 || before < 30<<20 {
		t.Errorf("%d avant, %d après, %v", before, info.Size(), err)
	}
}

// TestStatsRetention : 13 mois de statistiques.
func TestStatsRetention(t *testing.T) {
	l := start(t, temp(t), Options{})
	send(l, "a.fr", host.LogStats, now.AddDate(0, 0, -397), 1)
	send(l, "a.fr", host.LogStats, now.AddDate(0, 0, -390), 1)
	l.flush(t.Context())
	if err := l.store.trimStats(t.Context(), now); err != nil || number(t, l.store, countHourly) != 1 {
		t.Fatal(err)
	}
}

// TestFullDisk : disque presque plein, le détail s'arrête, les statistiques
// continuent, puis tout reprend.
func TestFullDisk(t *testing.T) {
	t.Parallel()
	var free atomic.Uint64
	free.Store(minFreeDisk - 1)
	l := start(t, temp(t), Options{FreeDisk: func() (uint64, error) { return free.Load(), nil }})
	paused := func(want bool) func() bool {
		return func() bool { s, _ := l.Status(t.Context()); return s.Paused == want }
	}
	eventually(t, "pause", paused(true))
	send(l, "a.fr", host.LogFull, now, 5)
	free.Store(minFreeDisk)
	eventually(t, "reprise", paused(false))
	send(l, "a.fr", host.LogFull, now, 2)
	l.flush(t.Context())
	status, err := l.Status(t.Context())
	if a, b := number(t, l.store, countRequests), number(t, l.store, countHourly); a != 2 || b != 7 || status.Lost != 5 || err != nil {
		t.Fatal(a, b, status, err)
	}
}

// TestDamaged : une base illisible, au démarrage ou en marche, est mise de côté.
func TestDamaged(t *testing.T) {
	t.Parallel()
	path := temp(t)
	garbage := bytes.Repeat([]byte("pas une base "), 1000)
	if err := os.WriteFile(path, garbage, 0o644); err != nil {
		t.Fatal(err)
	}
	l := start(t, path, Options{})
	if kept, _ := os.ReadFile(path + damagedSuffix); !bytes.Equal(kept, garbage) {
		t.Error("rien de côté")
	}
	send(l, "a.fr", host.LogFull, now, 10)
	if err := l.flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s, err := l.Status(t.Context()); err != nil || time.Since(time.Unix(s.Damaged, 0)) > time.Minute {
		t.Error(s, err)
	}
	for _, name := range []string{path, path + damagedSuffix} {
		if info, err := os.Stat(name); err != nil || info.Mode().Perm() != 0o600 {
			t.Error(name, info.Mode(), err)
		}
	}
	// En marche : le fichier est écrasé sous nos pieds. Aucune connexion ne reste
	// ouverte, sa mémoire cacherait le problème.
	l.store.conn().SetMaxIdleConns(0)
	if _, err := l.store.conn().Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	send(l, "a.fr", host.LogFull, now, 3)
	eventually(t, "remplacement", func() bool {
		var n int
		return l.store.conn().QueryRow(countRequests).Scan(&n) == nil && n == 3
	})
	// Un second constat sur l'ancienne base ne met pas la neuve de côté.
	old, _ := os.ReadFile(path + damagedSuffix)
	stale, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer stale.Close()
	if err := l.store.replace(stale); err != nil {
		t.Fatal(err)
	}
	if kept, _ := os.ReadFile(path + damagedSuffix); !bytes.Equal(kept, old) {
		t.Error("base abîmée écrasée")
	}
}

// TestTooNew : la base d'une version plus récente reste intacte.
func TestTooNew(t *testing.T) {
	path := temp(t)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.conn().Exec("PRAGMA user_version = 99")
	s.Close()
	before, _ := os.ReadFile(path)
	if _, err := Open(path); !errors.Is(err, store.ErrTooNew) {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("base modifiée")
	}
}

// TestWAFEvents : les règles arrivent avant ou après la requête, et ne sont gardées
// qu'avec elle.
func TestWAFEvents(t *testing.T) {
	t.Parallel()
	l := start(t, temp(t), Options{})
	request := func(ref string, level host.LogLevel) {
		l.Write(append(caddyLine(func(line, _ map[string]any) {
			line["ts"], line["gw_log"] = float64(now.Unix()), level
			if level == host.LogFull { // Caddy ne donne la référence qu'à ce niveau
				line["gw_waf"] = ref
			}
		}), '\n'))
	}
	signal := func(ref string) {
		l.WAF(waf.Event{Ref: ref, At: now.Unix(), Blocked: true, Rules: []waf.Rule{{ID: 942100, Message: "SQL"}}})
	}
	signal("avant")
	request("avant", host.LogFull)
	request("après", host.LogFull)
	signal("après")
	signal("stats")
	request("stats", host.LogStats)
	request("sans règle", host.LogFull)
	if err := l.flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := number(t, l.store, "SELECT count(*) FROM waf_events WHERE blocked AND rules LIKE '%942100%' AND ref IN ('avant','après')"); n != 2 {
		t.Error(n)
	}
	if n := number(t, l.store, "SELECT count(*) FROM waf_events"); n != 2 {
		t.Error(n)
	}
	for i := range 3 * maxHeld {
		signal(fmt.Sprint(i))
		request(fmt.Sprint(-i), host.LogFull)
	}
	if len(l.held.m) > maxHeld || len(l.seen.m) > maxHeld || len(l.held.order) > maxHeld {
		t.Error("mémoire sans borne")
	}
}

// TestClear : il ne reste rien, ni en base, ni en attente, ni dans les fichiers.
func TestClear(t *testing.T) {
	t.Parallel()
	path := temp(t)
	os.WriteFile(path, []byte(strings.Repeat("abîmée", 500)), 0o600)
	l := start(t, path, Options{})
	send(l, "marque.fr", host.LogFull, now, 5000)
	l.flush(t.Context())
	send(l, "marque.fr", host.LogFull, now, 10)
	if err := l.Clear(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a, b := number(t, l.store, countRequests), number(t, l.store, countHourly); a != 0 || b != 0 {
		t.Error(a, b)
	}
	for _, name := range []string{path, path + "-wal"} {
		if data, _ := os.ReadFile(name); bytes.Contains(data, []byte("marque.fr")) {
			t.Error("trace dans", name)
		}
	}
	if _, err := os.Stat(path + damagedSuffix); !os.IsNotExist(err) {
		t.Error("base mise de côté encore là")
	}
}
