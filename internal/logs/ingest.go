package logs

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"log"
	"slices"
	"sync"
	"time"

	"gatewarden/internal/caddylog"
	"gatewarden/internal/store"
	"gatewarden/internal/waf"
)

const (
	// maxQueue borne les requêtes en attente d'écriture, en mémoire. Au-delà, leur
	// détail est perdu ; les statistiques, elles, restent justes.
	maxQueue = 10_000
	// batchSize et batchDelay décident du moment d'écrire.
	batchSize  = 1000
	batchDelay = time.Second
	// maxLine borne une ligne de Caddy : 1 Mio d'en-têtes, une fois échappés.
	maxLine = 8 << 20
	// minFreeDisk est la place laissée libre sur le disque : le reste de Gatewarden
	// en a besoin, les certificats d'abord.
	minFreeDisk = 512 << 20
	// maxHeld borne les événements du WAF en attente de leur requête, et les
	// références récentes en attente d'un événement.
	maxHeld = 2000
)

// Options règle un Service.
type Options struct {
	Now      func() time.Time       // time.Now si nil
	Settings store.LogSettings      // voir aussi Configure
	FreeDisk func() (uint64, error) // place libre ; nil : non vérifiée
	Other    io.Writer              // reçoit les lignes qui ne sont pas des requêtes ; nil : perdues
}

// Service lit les requêtes que Caddy écrit et les range dans la base.
type Service struct {
	store   *Store
	options Options

	reading sync.Mutex // une seule lecture à la fois
	lines   caddylog.Lines

	mu       sync.Mutex
	settings store.LogSettings
	next     batch // en attente
	writing  batch // en cours d'écriture, repris après un échec
	paused   bool  // disque presque plein
	failing  bool  // la dernière écriture a échoué
	held     refs[waf.Event]
	seen     refs[struct{}]
	recent   map[string]*recentRing // par site
	counters map[string]*Counters   // par site, depuis le démarrage

	flushing sync.Mutex // une seule écriture de lot à la fois
	wake     chan struct{}
	stop     chan struct{}
	done     chan struct{}
	closing  sync.Once

	searches chan struct{} // un jeton par recherche en cours
	budget   time.Duration // searchBudget, raccourci par les tests
}

// refs est une table bornée, qui oublie les références les plus anciennes.
type refs[T any] struct {
	m     map[string]T
	order []string
}

// put retient value.
func (r *refs[T]) put(ref string, value T) {
	if r.m == nil {
		r.m = map[string]T{}
	}
	if _, ok := r.m[ref]; !ok {
		if len(r.order) >= maxHeld {
			delete(r.m, r.order[0])
			r.order = r.order[1:]
		}
		r.order = append(r.order, ref)
	}
	r.m[ref] = value
}

// take renvoie la valeur de ref et la retire. Sa place dans l'ordre reste prise
// jusqu'à son tour, sans conséquence.
func (r *refs[T]) take(ref string) (T, bool) {
	v, ok := r.m[ref]
	delete(r.m, ref)
	if ok {
		if i := slices.Index(r.order, ref); i >= 0 {
			r.order = slices.Delete(r.order, i, i+1)
		}
	}
	return v, ok
}

// New lance un service qui écrit dans s, que Close fermera.
func New(s *Store, o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Other == nil {
		o.Other = io.Discard
	}
	l := &Service{store: s, options: o, settings: o.Settings, wake: make(chan struct{}, 1),
		stop: make(chan struct{}), done: make(chan struct{}), searches: make(chan struct{}, maxSearches), budget: searchBudget}
	l.next.hours = map[hourKey]*counts{}
	l.recent = map[string]*recentRing{}
	l.counters = map[string]*Counters{}
	l.lines = caddylog.Lines{Max: maxLine, Line: l.line, TooLong: func([]byte) {}}
	go l.run()
	return l
}

// SetOther remplace Options.Other. À appeler avant la première écriture.
func (l *Service) SetOther(w io.Writer) { l.options.Other = w }

// Write lit ce que Caddy écrit sur sa sortie standard. Elle n'attend jamais la base
// et n'échoue jamais : Caddy attendrait avec elle, et tous les sites avec lui.
func (l *Service) Write(p []byte) (int, error) {
	l.reading.Lock()
	defer l.reading.Unlock()
	l.lines.Write(p)
	return len(p), nil
}

// line range une ligne : une requête, ou un message à transmettre.
func (l *Service) line(line []byte) {
	r, level, ok := parse(line)
	if !ok {
		if !bytes.Contains(line, loggerMark) { // sinon, une requête à ne pas compter
			l.options.Other.Write(append(slices.Clone(line), '\n'))
		}
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	lost := false
	if keepsDetail(level) {
		if l.settings.MaskIP {
			r.IP = MaskIP(r.IP)
		}
		if lost = l.paused || len(l.next.requests)+len(l.writing.requests) >= maxQueue; !lost {
			l.next.requests = append(l.next.requests, r)
			l.match(r)
		}
	}
	key := hourKey{r.At / 1000 / 3600 * 3600, r.Site}
	c := l.next.hours[key]
	if c == nil {
		c = &counts{}
		l.next.hours[key] = c
	}
	c.add(r, lost)
	l.countRecent(r)
	l.countSinceStart(r)
	if len(l.next.requests) >= batchSize {
		l.signal()
	}
}

// signal réveille l'écriture, sans attendre.
func (l *Service) signal() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// match joint à r l'événement du WAF déjà reçu, ou note qu'il peut encore arriver :
// il vient par un autre chemin.
func (l *Service) match(r Request) {
	if r.Ref == "" {
		return
	}
	if e, ok := l.held.take(r.Ref); ok {
		l.next.events = append(l.next.events, event{r.Ref, r.At, e.Blocked, e.Rules})
	} else {
		l.seen.put(r.Ref, struct{}{})
	}
}

// WAF reçoit une requête signalée par le pare-feu. Ses règles ne sont gardées que si
// le détail de la requête l'est.
func (l *Service) WAF(e waf.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.seen.take(e.Ref); ok {
		l.next.events = append(l.next.events, event{e.Ref, e.At * 1000, e.Blocked, e.Rules})
	} else {
		l.held.put(e.Ref, e)
	}
}

// Configure applique de nouveaux réglages. L'existant n'est pas réécrit.
func (l *Service) Configure(s store.LogSettings) {
	l.mu.Lock()
	l.settings = s
	l.mu.Unlock()
	l.signal()
}

// MaskIP dit si la fin des adresses est effacée.
func (l *Service) MaskIP() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.settings.MaskIP
}

// run écrit les lots et fait le ménage, jusqu'à Close.
func (l *Service) run() {
	defer close(l.done)
	tick := time.NewTicker(batchDelay)
	defer tick.Stop()
	var cleaned time.Time
	for {
		select {
		case <-l.stop:
			return
		case <-l.wake:
		case <-tick.C:
		}
		l.checkDisk()
		l.flush(context.Background())
		l.trim()
		if now := l.options.Now(); now.Sub(cleaned).Abs() > time.Hour {
			cleaned = now
			db := l.store.conn()
			l.failed(db, l.store.trimStats(context.Background(), now))
		}
	}
}

// checkDisk arrête le détail quand le disque est presque plein, et le reprend
// ensuite.
func (l *Service) checkDisk() {
	if l.options.FreeDisk == nil {
		return
	}
	free, err := l.options.FreeDisk()
	if err != nil {
		return
	}
	l.mu.Lock()
	was := l.paused
	l.paused = free < minFreeDisk
	now := l.paused
	l.mu.Unlock()
	if now != was {
		if now {
			log.Printf("moins de %d Mio libres : le détail des requêtes n'est plus enregistré", minFreeDisk>>20)
		} else {
			log.Print("détail des requêtes de nouveau enregistré")
		}
	}
}

// flush écrit tout ce qui attend. Après un échec, le même lot est repris plus tard :
// rien n'est compté deux fois.
func (l *Service) flush(ctx context.Context) error {
	l.flushing.Lock()
	defer l.flushing.Unlock()
	for {
		l.mu.Lock()
		if l.writing.empty() {
			l.writing, l.next = l.next, batch{hours: map[hourKey]*counts{}}
		}
		b := l.writing
		l.mu.Unlock()
		if b.empty() {
			return nil
		}
		db := l.store.conn()
		if err := l.store.save(ctx, b); err != nil {
			l.failed(db, err)
			return err
		}
		l.mu.Lock()
		l.writing, l.failing = batch{}, false
		l.mu.Unlock()
	}
}

// failed traite un échec de la base : il est journalisé une fois, et une base abîmée
// est remplacée. db est celle qui a échoué.
func (l *Service) failed(db *sql.DB, err error) {
	if err == nil {
		return
	}
	if store.DamagedError(err) {
		log.Printf("journal des requêtes abîmé, mis de côté dans %s : %v", l.store.path+damagedSuffix, err)
		if err = l.store.replace(db); err == nil {
			return
		}
	}
	l.mu.Lock()
	first := !l.failing
	l.failing = true
	l.mu.Unlock()
	if first {
		log.Printf("requêtes non enregistrées, nouvel essai chaque seconde : %v", err)
	}
}

// trim applique les limites de durée et de place.
func (l *Service) trim() {
	l.mu.Lock()
	s := l.settings
	l.mu.Unlock()
	if s.Days <= 0 || s.SizeMiB <= 0 {
		return
	}
	cutoff := l.options.Now().AddDate(0, 0, -s.Days)
	// Quelques lots par passage : les écritures n'attendent pas la fin d'un grand
	// ménage.
	for range 10 {
		db := l.store.conn()
		more, err := l.store.trim(context.Background(), cutoff, int64(s.SizeMiB)<<20)
		if l.failed(db, err); err != nil || !more {
			return
		}
	}
}

// Close écrit ce qui reste et ferme la base. Caddy doit être arrêté.
func (l *Service) Close() error {
	var err error
	l.closing.Do(func() {
		close(l.stop)
		<-l.done
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err = l.flush(ctx); err == nil {
			err = l.store.Close()
		} else {
			l.store.Close()
		}
	})
	return err
}

// Clear efface toutes les requêtes et toutes les statistiques.
func (l *Service) Clear(ctx context.Context) error {
	l.flushing.Lock()
	defer l.flushing.Unlock()
	l.mu.Lock()
	l.next, l.writing = batch{hours: map[hourKey]*counts{}}, batch{}
	l.held, l.seen = refs[waf.Event]{}, refs[struct{}]{}
	l.mu.Unlock()
	return l.store.clear(ctx)
}

// Status décrit l'état du journal.
type Status struct {
	Lost    int64 `json:"lost"`    // détails perdus depuis 24 heures
	Paused  bool  `json:"paused"`  // disque presque plein
	Failing bool  `json:"failing"` // la base refuse les écritures
	Damaged int64 `json:"damaged"` // mise de côté d'une base illisible, secondes Unix ; 0 : aucune
	Oldest  int64 `json:"oldest"`  // plus ancienne requête, millisecondes Unix ; 0 : aucune
	Size    int64 `json:"size"`    // octets occupés
}

// Status renvoie l'état du journal.
func (l *Service) Status(ctx context.Context) (out Status, err error) {
	since := l.options.Now().Add(-24*time.Hour).Unix() / 3600 * 3600
	l.mu.Lock()
	out.Paused, out.Failing = l.paused, l.failing
	for _, b := range []batch{l.next, l.writing} {
		for key, c := range b.hours {
			if key.hour >= since {
				out.Lost += c.Lost
			}
		}
	}
	l.mu.Unlock()
	if at := l.store.damagedAt(); !at.IsZero() {
		out.Damaged = at.Unix()
	}
	var lost int64
	if err = l.store.conn().QueryRowContext(ctx, "SELECT coalesce(sum(lost), 0) FROM hourly WHERE hour >= ?", since).Scan(&lost); err != nil {
		return out, err
	}
	out.Lost += lost
	if out.Oldest, err = l.store.oldest(ctx); err != nil {
		return out, err
	}
	out.Size, _, err = l.store.size(ctx)
	return out, err
}
