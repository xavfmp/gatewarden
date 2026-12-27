package autobackup

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"gatewarden/internal/backup"
	"gatewarden/internal/store"
)

const (
	// graceMinutes laisse à la machine le temps de démarrer, et d'apprendre l'heure.
	graceMinutes = 10
	// lockMinutes est l'attente d'une sauvegarde demandée pendant une autre opération.
	lockMinutes = 1
)

// retryMinutes sépare un échec du nouvel essai ; la dernière valeur se répète.
var retryMinutes = []int{5, 15, 60}

// errBusy : une sauvegarde manuelle ou une restauration est en cours.
var errBusy = &Error{Code: "backup_busy"}

// Service fait chaque jour une sauvegarde et la range dans les destinations activées.
type Service struct {
	db               *store.Store
	dataDir, version string
	lock             *sync.Mutex // une seule sauvegarde ou restauration à la fois
	minute           time.Duration
	now              func() time.Time
	open             func(store.AutoBackup, string) Destination // remplacé par les tests

	// Ce qui suit n'appartient qu'au tour en cours.
	settings int // version des réglages au tour précédent
	tries    map[string]int
	next     map[string]time.Time // pas de nouvel essai avant

	asked   chan struct{}
	mu      sync.Mutex
	running bool // une sauvegarde est en cours, ou demandée
}

// New prépare le service. lock est partagé avec les sauvegardes et restaurations de l'API.
// minute vaut une minute, sauf dans les essais.
func New(db *store.Store, dataDir, version string, lock *sync.Mutex, minute time.Duration) *Service {
	return &Service{db: db, dataDir: dataDir, version: version, lock: lock, minute: minute, now: time.Now, open: Open,
		tries: map[string]int{}, next: map[string]time.Time{}, asked: make(chan struct{}, 1)}
}

// Running dit si une sauvegarde automatique est en cours.
func (s *Service) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// begin note le début d'une sauvegarde ; faux s'il y en a déjà une.
func (s *Service) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return false
	}
	s.running = true
	return true
}

func (s *Service) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.running = false
}

// Now demande une sauvegarde immédiate vers toutes les destinations activées ; faux si une
// autre est déjà en cours. Running en dit la fin, et la base le résultat.
func (s *Service) Now() bool {
	if !s.begin() {
		return false
	}
	s.asked <- struct{}{}
	return true
}

// Run surveille l'heure jusqu'à la fin de ctx, qui interrompt aussi un envoi en cours.
func (s *Service) Run(ctx context.Context) {
	started := time.Now()
	tick := time.NewTicker(s.minute)
	defer tick.Stop()
	for {
		var err error
		select {
		case <-ctx.Done():
			return
		case <-s.asked:
			err = s.demanded(ctx)
			s.end()
		case <-tick.C:
			if time.Since(started) < graceMinutes*s.minute || !s.begin() {
				continue
			}
			err = s.round(ctx)
			s.end()
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("sauvegarde automatique : %v", err)
		}
	}
}

// read lit l'état des destinations, puis les réglages. Dans cet ordre, un changement entre
// les deux fait au pire ignorer un résultat, jamais l'attribuer à la nouvelle adresse.
func (s *Service) read(ctx context.Context) (a store.AutoBackup, states map[string]store.BackupState, err error) {
	if states, err = s.db.BackupStates(ctx); err == nil {
		a, err = s.db.AutoBackup(ctx)
	}
	return a, states, err
}

// demanded fait la sauvegarde demandée.
func (s *Service) demanded(ctx context.Context) error {
	a, states, err := s.read(ctx)
	if err != nil {
		return err
	}
	for deadline := time.Now().Add(lockMinutes * s.minute); ; {
		err := s.backup(ctx, a, states, a.Enabled())
		if err != errBusy {
			return err
		}
		if time.Now().After(deadline) {
			return s.failed(ctx, states, a.Enabled(), err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.minute / 60):
		}
	}
}

// round fait les sauvegardes dont l'heure est venue.
func (s *Service) round(ctx context.Context) error {
	a, states, err := s.read(ctx)
	if err != nil {
		return err
	}
	if a.Version != s.settings { // de nouveaux réglages valent un nouvel essai immédiat
		s.settings = a.Version
		clear(s.tries)
		clear(s.next)
	}
	loc, err := time.LoadLocation(a.Zone)
	if err != nil {
		loc = time.UTC
	}
	now := s.now()
	var due []string
	for _, name := range a.Enabled() {
		// Une attente plus longue que la plus longue vient d'une horloge remise à l'heure.
		wait := s.next[name].Sub(now)
		waiting := wait > 0 && wait <= time.Duration(retryMinutes[len(retryMinutes)-1])*s.minute
		if Due(now, states[name].OKAt, a.Hour, loc) && !waiting {
			due = append(due, name)
		}
	}
	if len(due) == 0 {
		return nil
	}
	if err := s.backup(ctx, a, states, due); err != errBusy { // sinon, au tour suivant
		return err
	}
	return nil
}

// backup fait une sauvegarde, la relit, puis l'envoie aux destinations names, chacune à
// part : une destination lente ou en panne ne gêne pas les autres. states est leur état d'avant.
func (s *Service) backup(ctx context.Context, a store.AutoBackup, states map[string]store.BackupState, names []string) error {
	if len(names) == 0 {
		return nil
	}
	if !s.lock.TryLock() {
		return errBusy
	}
	now := s.now()
	path, size, err := s.write(ctx, a.Secrets.Passphrase, now)
	s.lock.Unlock() // l'envoi peut durer : il ne bloque pas une restauration
	if path != "" {
		defer os.Remove(path)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("sauvegarde automatique impossible : %v", err)
		code := CodeInternal
		if errors.Is(err, backup.ErrTooLarge) {
			code = CodeOversize
		}
		return s.failed(ctx, states, names, &Error{Code: code})
	}
	name := Name(a.Installation, now)
	results := make([]error, len(names))
	warnings := make([]string, len(names))
	var wg sync.WaitGroup
	for i, to := range names {
		wg.Go(func() { warnings[i], results[i] = ship(ctx, s.open(a, to), a, path, name, size, now) })
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err() // interrompue par l'arrêt : à refaire, sans rien conclure
	}
	var failures []error
	for i, to := range names {
		if results[i] != nil {
			log.Printf("sauvegarde automatique, %s : %v", to, results[i])
			failures = append(failures, s.failed(ctx, states, []string{to}, results[i]))
			continue
		}
		log.Printf("sauvegarde automatique, %s : %s", to, name)
		delete(s.tries, to)
		delete(s.next, to)
		failures = append(failures, s.db.BackupDone(ctx, to, states[to].Token, name, size, warnings[i], s.now()))
	}
	return errors.Join(failures...)
}

// write écrit la sauvegarde dans un fichier de passage, puis la relit entièrement.
func (s *Service) write(ctx context.Context, passphrase string, now time.Time) (path string, size int64, err error) {
	dir := backup.TempDir(s.dataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, err
	}
	f, err := os.CreateTemp(dir, "auto-")
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	// Chiffrer puis relire demandent 256 Mio chacun : les rendre entre les deux, et après.
	defer debug.FreeOSMemory()
	if err := backup.Write(ctx, f, s.db, s.dataDir, s.version, passphrase, now); err != nil {
		return f.Name(), 0, err
	}
	debug.FreeOSMemory()
	if size, err = f.Seek(0, io.SeekEnd); err != nil {
		return f.Name(), 0, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return f.Name(), 0, err
	}
	return f.Name(), size, backup.Verify(ctx, f, passphrase, s.dataDir)
}

// ship range la sauvegarde path dans d, puis seulement efface les copies en trop.
func ship(ctx context.Context, d Destination, a store.AutoBackup, path, name string, size int64, now time.Time) (warning string, err error) {
	f, err := os.Open(path) // chacun le sien : un envoi abandonné peut encore le lire
	if err != nil {
		return "", err
	}
	defer f.Close()
	files, err := Store(ctx, d, name, f, size)
	if Code(err) == CodeCrowded {
		return CodeCrowded, nil // la copie est bonne ; seules les anciennes restent
	}
	if err != nil {
		return "", err
	}
	names := make([]string, len(files))
	for i, x := range files {
		names[i] = x.Name
	}
	old := Expired(names, a.Installation, a.Keep, now)
	for _, x := range names {
		if abandoned(x, a.Installation) {
			old = append(old, x)
		}
	}
	// Une destination lente à effacer ne doit pas retenir la sauvegarde suivante.
	ctx, cancel := context.WithTimeout(ctx, cleaning)
	defer cancel()
	for _, x := range old {
		if x == name {
			continue
		}
		if err := remove(ctx, d, x); err != nil {
			return CodeKeep, nil // un refus vaut pour toutes
		}
	}
	return "", nil
}

// failed note l'échec err de chaque destination et l'heure du prochain essai.
func (s *Service) failed(ctx context.Context, states map[string]store.BackupState, names []string, err error) error {
	var failures []error
	now := s.now()
	for _, name := range names {
		wait := retryMinutes[min(s.tries[name], len(retryMinutes)-1)]
		s.tries[name]++
		s.next[name] = now.Add(time.Duration(wait) * s.minute)
		failures = append(failures, s.db.BackupFailed(ctx, name, states[name].Token, Code(err), now))
	}
	return errors.Join(failures...)
}
