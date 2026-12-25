package alert

import (
	"context"
	"log"
	"maps"
	"net"
	"strconv"
	"sync"
	"time"

	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// heartbeatMinutes sépare deux signes de vie.
const heartbeatMinutes = 5

// ChannelStatus est le résultat du dernier envoi d'un canal.
type ChannelStatus struct {
	Code string `json:"code"` // cause de l'échec ; vide : réussi
	At   int64  `json:"at"`   // secondes Unix
}

// Service regarde l'état de Gatewarden chaque minute et prévient l'administrateur.
type Service struct {
	db      *store.Store
	sources Sources
	minute  time.Duration
	now     func() time.Time
	// dial joint directement une cible, en dialDelay au plus. Les tests les remplacent,
	// comme channels.
	dial      func(ctx context.Context, target string) error
	dialDelay time.Duration
	channels  func(store.AlertSettings) map[string]Channel

	// Ce qui suit n'appartient qu'au tour en cours.
	tracker *Tracker             // nil jusqu'au premier tour
	trouble map[string]time.Time // sites dont la cible a manqué récemment
	started bool                 // un premier tour a abouti
	version int                  // des réglages, au tour précédent
	beat    time.Time            // dernier signe de vie
	failing bool                 // le tour précédent n'a pas abouti

	sends  sync.WaitGroup // envois en cours
	mu     sync.Mutex
	boxes  map[string]*outbox
	status map[string]ChannelStatus
}

// New prépare le service. minute vaut une minute, sauf dans les essais, où toutes les
// durées raccourcissent avec elle.
func New(db *store.Store, sources Sources, minute time.Duration) *Service {
	return &Service{db: db, sources: sources, minute: minute, now: time.Now, dialDelay: targetDelay, channels: channels,
		trouble: map[string]time.Time{}, boxes: map[string]*outbox{}, status: map[string]ChannelStatus{},
		dial: func(ctx context.Context, target string) error {
			c, err := new(net.Dialer).DialContext(ctx, "tcp", target)
			if err == nil {
				c.Close()
			}
			return err
		}}
}

// targetOf renvoie la cible de h, « hôte:port ».
func targetOf(h host.Host) string { return net.JoinHostPort(h.TargetHost, strconv.Itoa(h.TargetPort)) }

// Run fait un tour par minute jusqu'à la fin de ctx, jamais deux à la fois. Le premier
// attend une minute : au démarrage, tout est encore muet.
func (s *Service) Run(ctx context.Context) {
	defer s.sends.Wait()
	tick := time.NewTicker(s.minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		err := s.round(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil && !s.failing { // une fois par panne
			log.Printf("alertes : surveillance interrompue : %v", err)
		}
		s.failing = err != nil
	}
}

// round fait un tour : regarder, juger, enregistrer, prévenir.
func (s *Service) round(ctx context.Context) error {
	settings, err := s.db.AlertSettings(ctx)
	if err != nil {
		return err
	}
	if s.tracker == nil {
		open, err := s.db.OpenAlerts(ctx)
		if err != nil {
			return err
		}
		s.tracker = NewTracker(s.minute, open)
	}
	v, err := s.look(ctx, settings, s.now())
	if err != nil {
		return err
	}
	now := s.now()
	s.tracker.Observe(now, v.seen, v.sight)
	if changed := s.tracker.Changed(); len(changed) > 0 {
		if err := s.db.SaveAlerts(ctx, changed, now); err != nil {
			// Prévenir compte plus que se souvenir ; l'écriture sera reprise au tour suivant.
			log.Printf("alertes non enregistrées : %v", err)
		} else {
			s.tracker.Saved()
		}
	}
	to := s.channels(settings)
	open := s.tracker.Open() // avant que Message ne les marque annoncées
	s.queue(settings.Version, to, open, s.tracker.Message(now, len(to) == 0))
	s.deliver(ctx, settings, to, now)
	if settings.Heartbeat.Enabled && (s.beat.IsZero() || now.Sub(s.beat).Abs() >= time.Duration(heartbeatMinutes)*s.minute-s.minute/2) {
		s.beat = now
		s.sends.Go(func() { s.send(ctx, HeartbeatChannel, heartbeat(settings.Secrets.HeartbeatURL), "", "", nil) })
	}
	return nil
}

// queue confie m à chaque canal. De nouveaux réglages valent un nouvel essai immédiat, et
// un canal ajouté apprend d'abord les alertes déjà en cours, open.
func (s *Service) queue(version int, to map[string]Channel, open []Alert, m *Message) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version != s.version {
		s.version = version
		s.beat = time.Time{}
		clear(s.status)
		for name, box := range s.boxes {
			box.next = time.Time{}
			if to[name] == nil { // canal coupé
				delete(s.boxes, name)
			}
		}
	}
	for name := range to {
		if s.boxes[name] == nil {
			s.boxes[name] = &outbox{minute: s.minute}
			// Au démarrage, elles sont déjà connues, ou m les contient.
			if s.started && len(open) > 0 {
				s.boxes[name].add(&Message{New: open})
			}
		}
		s.boxes[name].forget(s.tracker.Silent())
		if m != nil {
			s.boxes[name].add(m)
		}
	}
	s.started = true
}

// deliver lance les envois en attente, chacun à part : un canal lent ne retarde ni les
// autres, ni le tour suivant.
func (s *Service) deliver(ctx context.Context, settings store.AlertSettings, to map[string]Channel, now time.Time) {
	loc, err := time.LoadLocation(settings.Zone)
	if err != nil {
		loc = time.UTC
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, c := range to {
		box := s.boxes[name]
		m := box.take(now)
		if m == nil {
			continue
		}
		s.sends.Go(func() {
			title, body := m.Text(settings.Lang, loc)
			sent := s.send(ctx, name, c, title, body, m)
			s.mu.Lock()
			box.done(now, sent)
			s.mu.Unlock()
			if !sent {
				return
			}
			var ids []int64
			for _, a := range m.all() {
				if a.ID != 0 {
					ids = append(ids, a.ID)
				}
			}
			// Arrivé, même si Gatewarden s'arrête maintenant.
			save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := s.db.AlertsTold(save, ids, now); err != nil {
				log.Printf("alertes : %v", err)
			}
		})
	}
}

// send envoie par c et note le résultat.
func (s *Service) send(ctx context.Context, name string, c Channel, title, body string, m *Message) (sent bool) {
	limited, cancel := context.WithTimeout(ctx, sendDelay)
	defer cancel()
	err := failure(limited, c.Send(limited, title, body, m))
	if ctx.Err() != nil && err != nil {
		return false // interrompu par l'arrêt
	}
	status := ChannelStatus{At: s.now().Unix()}
	if err != nil {
		status.Code = err.(*SendError).Code
	}
	s.mu.Lock()
	first := err != nil && s.status[name].Code == ""
	s.status[name] = status
	s.mu.Unlock()
	if first {
		log.Printf("alertes, %s : %v", name, err)
	}
	return err == nil
}

// Status renvoie le résultat du dernier envoi de chaque canal.
func (s *Service) Status() map[string]ChannelStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.status)
}
