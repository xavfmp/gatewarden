package directory

import (
	"context"
	"errors"
	"sync"
	"time"

	"gatewarden/internal/store"
)

// running borne les demandes simultanées à l'annuaire.
const running = 8

// Status est le résultat du dernier échange avec l'annuaire.
type Status struct {
	Code   string `json:"code"`   // panne ; vide : il a répondu, ou n'a pas été interrogé
	Detail string `json:"detail"` // message technique
	Since  int64  `json:"since"`  // début de la panne, secondes Unix
}

// Service interroge l'annuaire avec les réglages enregistrés.
type Service struct {
	store  *store.Store
	slots  chan struct{}
	mu     sync.Mutex
	status Status
}

// New crée le service. Tant que l'annuaire est désactivé, il refuse tout.
func New(s *store.Store) *Service {
	return &Service{store: s, slots: make(chan struct{}, running)}
}

// Status renvoie l'état connu de l'annuaire.
func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// Enabled dit si l'annuaire est en service.
func (s *Service) Enabled(ctx context.Context) (bool, error) {
	d, err := s.store.Directory(ctx)
	return d.Enabled, err
}

// Login vérifie le mot de passe de name : ErrDenied ou ErrAmbiguous s'il n'entre
// pas, ErrUnavailable si l'annuaire ne peut pas répondre.
func (s *Service) Login(ctx context.Context, name, password string) (store.Member, error) {
	return s.ask(ctx, func(c client) (store.Member, error) { return c.login(ctx, name, password) })
}

// Lookup relit une personne par son identifiant stable ; ErrDenied : elle n'est plus
// admise.
func (s *Service) Lookup(ctx context.Context, id string) (store.Member, error) {
	return s.ask(ctx, func(c client) (store.Member, error) { return c.lookup(ctx, id) })
}

// ask pose une question à l'annuaire et retient s'il a répondu.
func (s *Service) ask(ctx context.Context, question func(client) (store.Member, error)) (store.Member, error) {
	d, err := s.store.Directory(ctx)
	if err != nil {
		return store.Member{}, err
	}
	if !d.Enabled {
		return store.Member{}, ErrDenied
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-time.After(timeout):
		return store.Member{}, &Failure{"directory_unreachable", errors.New("trop de demandes en attente")}
	case <-ctx.Done():
		return store.Member{}, &Failure{"directory_unreachable", ctx.Err()}
	}
	m, err := question(client{d})
	// Un visiteur qui s'en va interrompt l'échange : ce n'est pas une panne.
	if !errors.Is(ctx.Err(), context.Canceled) {
		s.note(err)
	}
	return m, err
}

// note met à jour l'état de l'annuaire.
func (s *Service) note(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var f *Failure
	switch {
	case !errors.As(err, &f) || f.Code == "directory_person": // il a répondu
		s.status = Status{}
	case s.status.Code == "":
		s.status = Status{f.Code, f.Error(), time.Now().Unix()}
	default:
		s.status.Code, s.status.Detail = f.Code, f.Error()
	}
}

// Forget oublie l'état, les réglages ayant changé.
func (s *Service) Forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = Status{}
}

// Test cherche name avec les réglages d, sans les enregistrer.
func Test(ctx context.Context, d store.Directory, name string) (store.Member, error) {
	return client{d}.byName(ctx, name)
}
