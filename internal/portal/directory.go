package portal

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"sync"
	"time"

	"gatewarden/internal/directory"
	"gatewarden/internal/store"
)

// Directory est l'annuaire des membres qui ne sont pas gérés ici (voir
// directory.Service).
type Directory interface {
	Enabled(ctx context.Context) (bool, error)
	Status() directory.Status
	Login(ctx context.Context, name, password string) (store.Member, error)
	Lookup(ctx context.Context, id string) (store.Member, error)
}

const (
	recheckTime = 5 * time.Minute  // âge à partir duquel une personne est relue
	staleTime   = 10 * time.Minute // … et à partir duquel la visite attend la réponse
	retryTime   = time.Minute      // entre deux essais, annuaire en panne
)

// checks évite de relire deux fois la même personne à la fois.
type checks struct {
	mu    sync.Mutex
	until map[int64]time.Time // membre : pas de nouvel essai avant cette heure
}

// claim réserve la relecture du membre id ; false si elle est en cours ou vient
// d'échouer.
func (c *checks) claim(id int64, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Before(c.until[id]) {
		return false
	}
	c.until[id] = now.Add(retryTime)
	return true
}

// directoryEnabled dit si un annuaire est en service.
func (p *Portal) directoryEnabled(ctx context.Context) (bool, error) {
	if p.directory == nil {
		return false, nil
	}
	return p.directory.Enabled(ctx)
}

// recheck relit m dans l'annuaire, s'il en vient et ne l'a pas été depuis
// recheckTime. Une personne qui n'y est plus perd ses sessions : store.ErrNotFound.
// Annuaire en panne : ce qu'on sait d'elle reste valable.
func (p *Portal) recheck(ctx context.Context, m store.Member) (store.Member, error) {
	age := p.now().Sub(time.Unix(m.CheckedAt, 0))
	if m.Source != store.MemberLDAP || p.directory == nil || age < recheckTime || !p.checks.claim(m.ID, p.now()) {
		return m, nil
	}
	ctx = context.WithoutCancel(ctx) // la réponse servira aux visites suivantes
	if age < staleTime {
		// Personne n'attend : la visite passe avec ce qui est connu.
		go func() {
			if _, err := p.reread(ctx, m); err != nil && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, directory.ErrUnavailable) {
				log.Printf("portail : relecture dans l'annuaire : %v", err)
			}
		}()
		return m, nil
	}
	fresh, err := p.reread(ctx, m)
	if errors.Is(err, directory.ErrUnavailable) {
		return m, nil
	}
	return fresh, err
}

// reread relit m dans l'annuaire et enregistre ce qu'il en dit.
// directory.ErrUnavailable : panne ; store.ErrNotFound : la personne n'est plus
// admise, et ses sessions sont fermées.
func (p *Portal) reread(ctx context.Context, m store.Member) (store.Member, error) {
	person, err := p.directory.Lookup(ctx, m.ExternalID)
	switch {
	case errors.Is(err, directory.ErrDenied) || errors.Is(err, directory.ErrAmbiguous):
		err = p.store.Tx(ctx, func(tx *sql.Tx) error {
			if err := store.CloseMemberSessions(tx, m.ID, 0); err != nil {
				return err
			}
			return store.AddAudit(tx, p.now(), m.Name, "member.directory_gone", m.Name, "")
		})
		return store.Member{}, errors.Join(err, store.ErrNotFound)
	case err != nil:
		return store.Member{}, err
	}
	var out store.Member
	err = p.store.Tx(ctx, func(tx *sql.Tx) error {
		// Supprimée ici entre-temps, elle ne doit pas revenir d'elle-même.
		if _, err := store.MemberIn(ctx, tx, m.ID); err != nil {
			return err
		}
		out, err = store.SaveDirectoryMember(ctx, tx, person, p.now())
		return err
	})
	return out, err
}

// saveDirectory enregistre une personne qui vient de se connecter.
func (p *Portal) saveDirectory(ctx context.Context, person store.Member) (out store.Member, err error) {
	err = p.store.Tx(ctx, func(tx *sql.Tx) (err error) {
		out, err = store.SaveDirectoryMember(ctx, tx, person, p.now())
		return err
	})
	return out, err
}
