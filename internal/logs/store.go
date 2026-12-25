package logs

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"gatewarden/internal/geoip"
	"gatewarden/internal/store"
	"gatewarden/internal/waf"
)

//go:embed migrations/*.sql
var embedded embed.FS

// damagedSuffix nomme la base illisible mise de côté ; une seule est gardée.
const damagedSuffix = ".damaged"

// statsDays est le nombre de jours de statistiques gardés : 13 mois, pour comparer
// un mois à celui de l'année précédente.
const statsDays = 396

// trimStep est le nombre de requêtes effacées à la fois : la base n'est jamais
// retenue longtemps.
const trimStep = 10_000

// Store est la base des requêtes, ouverte.
type Store struct {
	path string

	mu sync.RWMutex // protège db, remplacée si elle est abîmée
	db *sql.DB

	write sync.Mutex // une seule écriture à la fois
}

// Open ouvre (ou crée) la base path. Une base illisible est mise de côté et
// remplacée par une neuve. Une base plus récente que ce programme donne
// store.ErrTooNew et reste intacte.
func Open(path string) (*Store, error) {
	db, err := openDB(path)
	if store.DamagedError(err) {
		log.Printf("journal des requêtes illisible, mis de côté dans %s : %v", path+damagedSuffix, err)
		if err = setAside(path); err == nil {
			db, err = openDB(path)
		}
	}
	if err != nil {
		return nil, err
	}
	return &Store{path: path, db: db}, nil
}

// openDB ouvre la base et vérifie qu'elle se lit.
func openDB(path string) (*sql.DB, error) {
	files, err := fs.Sub(embedded, "migrations")
	if err != nil {
		return nil, err
	}
	// La place des requêtes effacées doit pouvoir être rendue au disque : cela se
	// choisit une fois pour toutes, avant la première table. Fait à chaque connexion,
	// ce réglage demanderait le verrou d'écriture.
	if info, err := os.Stat(path); err != nil || info.Size() == 0 {
		db, err := store.OpenDB(path, embed.FS{}, false, "auto_vacuum(2)")
		if err != nil {
			return nil, err
		}
		if err := db.Close(); err != nil {
			return nil, err
		}
	}
	db, err := store.OpenDB(path, files, false,
		"synchronous(1)",               // une coupure de courant perd les dernières secondes, pas la base
		"journal_size_limit(16777216)", // le fichier -wal ne garde pas la taille d'une pointe
		"secure_delete(1)")             // une requête effacée l'est vraiment
	if err != nil {
		return nil, err
	}
	for _, table := range []string{"requests", "waf_events", "hourly"} {
		if _, err := db.Exec("SELECT * FROM " + table + " LIMIT 1"); err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, nil
}

// setAside met de côté la base path, à la place de la précédente.
func setAside(path string) error {
	if err := os.Rename(path, path+damagedSuffix); err != nil {
		return err
	}
	now := time.Now()
	return errors.Join(os.Chtimes(path+damagedSuffix, now, now), remove(path+"-wal"), remove(path+"-shm"))
}

// remove efface un fichier, s'il existe.
func remove(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// replace met de côté la base broken, abîmée en cours de route, et en crée une. Si
// elle l'a déjà été, rien ne change : deux lectures peuvent faire le même constat.
func (s *Store) replace(broken *sql.DB) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != broken {
		return nil
	}
	s.db.Close()
	if err := setAside(s.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	db, err := openDB(s.path)
	if err != nil {
		return err
	}
	s.db = db
	return nil
}

// damagedAt renvoie quand une base a été mise de côté, ou l'instant zéro.
func (s *Store) damagedAt() time.Time {
	info, err := os.Stat(s.path + damagedSuffix)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// conn renvoie la base en cours.
func (s *Store) conn() *sql.DB {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.db
}

// Close ferme la base.
func (s *Store) Close() error { return s.conn().Close() }

// event est une requête reconnue par le WAF, à garder.
type event struct {
	ref     string
	at      int64
	blocked bool
	rules   []waf.Rule
}

// batch est ce qui s'écrit d'un bloc.
type batch struct {
	requests []Request
	events   []event
	hours    map[hourKey]*counts
}

// empty dit s'il n'y a rien à écrire.
func (b batch) empty() bool { return len(b.requests)+len(b.events)+len(b.hours) == 0 }

var insertRequest = "INSERT INTO requests (" + strings.TrimPrefix(requestColumns, "id, ") + ") VALUES (?" + strings.Repeat(",?", 17) + ")"

// save écrit b en entier, ou rien : le détail et les statistiques vont ensemble.
func (s *Store) save(ctx context.Context, b batch) error {
	s.write.Lock()
	defer s.write.Unlock()
	tx, err := s.conn().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // sans effet après Commit
	if len(b.requests) > 0 {
		insert, err := tx.Prepare(insertRequest)
		if err != nil {
			return err
		}
		defer insert.Close()
		for _, r := range b.requests {
			if _, err := insert.Exec(r.At, r.Site, r.Host, r.IP, r.Method, r.Path, r.Query, r.Status, r.Duration, r.Received,
				r.Sent, r.Proto, r.Agent, r.Referer, r.Member, r.Ref, r.Refused, r.Cause); err != nil {
				return err
			}
		}
	}
	for _, e := range b.events {
		rules, _ := json.Marshal(append([]waf.Rule{}, e.rules...))
		if _, err := tx.Exec("INSERT OR REPLACE INTO waf_events (ref, at, blocked, rules) VALUES (?,?,?,?)", e.ref, e.at, e.blocked, string(rules)); err != nil {
			return err
		}
	}
	for key, c := range b.hours {
		if _, err := tx.Exec(upsertHour, append([]any{key.hour, key.site}, c.values()...)...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// size renvoie la place occupée par les données, en octets, et les pages libres.
func (s *Store) size(ctx context.Context) (used, free int64, err error) {
	var pages, unused, page int64
	err = s.conn().QueryRowContext(ctx, "SELECT p.page_count, f.freelist_count, s.page_size FROM pragma_page_count p, pragma_freelist_count f, pragma_page_size s").
		Scan(&pages, &unused, &page)
	return (pages - unused) * page, unused, err
}

// oldest renvoie la date de la plus ancienne requête, 0 s'il n'y en a pas.
func (s *Store) oldest(ctx context.Context) (at int64, err error) {
	err = s.conn().QueryRowContext(ctx, "SELECT coalesce(min(at), 0) FROM requests").Scan(&at)
	return at, err
}

// trim efface les requêtes d'avant cutoff, puis les plus anciennes tant que la base
// dépasse maxBytes, par lots au plus. more dit s'il en reste à effacer.
func (s *Store) trim(ctx context.Context, cutoff time.Time, maxBytes int64) (more bool, err error) {
	s.write.Lock()
	defer s.write.Unlock()
	db := s.conn()
	res, err := db.ExecContext(ctx, "DELETE FROM requests WHERE id IN (SELECT id FROM requests WHERE at < ? ORDER BY at LIMIT ?)", cutoff.UnixMilli(), trimStep)
	if err != nil {
		return false, err
	}
	deleted, _ := res.RowsAffected()
	if deleted == 0 {
		used, _, err := s.size(ctx)
		if err != nil {
			return false, err
		}
		if used > maxBytes {
			if res, err = db.ExecContext(ctx, "DELETE FROM requests WHERE id IN (SELECT id FROM requests ORDER BY at LIMIT ?)", trimStep); err != nil {
				return false, err
			}
			deleted, _ = res.RowsAffected()
		}
	}
	if deleted > 0 {
		// Les règles suivent leur requête.
		if _, err := db.ExecContext(ctx, "DELETE FROM waf_events WHERE at < (SELECT coalesce(min(at), 1 << 62) FROM requests) - 60000"); err != nil {
			return false, err
		}
	}
	if err := s.shrink(ctx); err != nil {
		return false, err
	}
	return deleted == trimStep, nil
}

// trimStats efface les statistiques trop anciennes.
func (s *Store) trimStats(ctx context.Context, now time.Time) error {
	s.write.Lock()
	defer s.write.Unlock()
	_, err := s.conn().ExecContext(ctx, "DELETE FROM hourly WHERE hour < ?", now.AddDate(0, 0, -statsDays).Unix())
	return err
}

// shrink rend au disque la place libre dès qu'elle compte : en marche normale, les
// requêtes suivantes la réutilisent.
func (s *Store) shrink(ctx context.Context) error {
	used, free, err := s.size(ctx)
	if err != nil || free < 256 || free*4096 < used/20 {
		return err
	}
	return vacuum(ctx, s.conn(), free)
}

// vacuum rend n pages au disque.
func vacuum(ctx context.Context, db *sql.DB, n int64) error {
	// La commande avance d'une page par ligne lue : il faut toutes les lire.
	rows, err := db.QueryContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", n))
	if err != nil {
		return err
	}
	for rows.Next() {
	}
	return errors.Join(rows.Err(), rows.Close())
}

// clear efface tout, base mise de côté comprise.
func (s *Store) clear(ctx context.Context) error {
	s.write.Lock()
	defer s.write.Unlock()
	db := s.conn()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM requests; DELETE FROM waf_events; DELETE FROM hourly"); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, free, err := s.size(ctx)
	if err != nil {
		return err
	}
	if err := vacuum(ctx, db, free); err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	return errors.Join(err, remove(s.path+damagedSuffix))
}

// requestColumns sont les colonnes de Request, dans l'ordre de scan.
const requestColumns = "id, at, site, host, ip, method, path, query, status, duration, received, sent, proto, agent, referer, member, ref, refused, cause"

// scan lit une ligne de requestColumns, et cherche le pays : ainsi les requêtes déjà
// gardées en ont un, et il suit les corrections de la base des pays.
func (r *Request) scan(row interface{ Scan(...any) error }) error {
	err := row.Scan(&r.ID, &r.At, &r.Site, &r.Host, &r.IP, &r.Method, &r.Path, &r.Query, &r.Status, &r.Duration, &r.Received,
		&r.Sent, &r.Proto, &r.Agent, &r.Referer, &r.Member, &r.Ref, &r.Refused, &r.Cause)
	r.Country = geoip.Country(r.IP)
	return err
}
