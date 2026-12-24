package api

import (
	"context"
	"log"
	"sync"

	"gatewarden/internal/caddycfg"
	"gatewarden/internal/dnsprovider"
	"gatewarden/internal/store"
)

// Engine est ce que le service attend du moteur (voir engine.Engine).
type Engine interface {
	Apply(ctx context.Context, cfg []byte) error
	Running() bool
}

// Service applique les changements : la base d'abord, puis Caddy.
type Service struct {
	store   *store.Store
	engine  Engine
	options caddycfg.Options
	// Secrets masque les identifiants DNS, les clés privées importées et la clé de CrowdSec dans les messages et les journaux.
	Secrets *dnsprovider.Redactor

	write sync.Mutex // un seul changement de configuration à la fois

	mu        sync.Mutex
	lastError string // dernier échec de chargement, affiché dans l'interface
}

// NewService assemble la base, le moteur et les options de génération.
func NewService(s *store.Store, e Engine, o caddycfg.Options) *Service {
	service := &Service{store: s, engine: e, options: o, Secrets: &dnsprovider.Redactor{}}
	if o.CrowdSec != nil {
		service.Secrets.Add(o.CrowdSec.Key)
	}
	return service
}

// LastError renvoie le dernier échec de chargement non résolu, ou "".
func (s *Service) LastError() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastError
}

// setLastError retient le résultat du dernier chargement.
func (s *Service) setLastError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastError = ""
	if err != nil {
		s.lastError = s.Secrets.Redact(err.Error())
	}
}

// Reapply charge dans Caddy la configuration correspondant à la base. Un échec
// n'arrête pas Gatewarden : l'interface doit rester disponible pour corriger.
func (s *Service) Reapply(ctx context.Context) {
	s.write.Lock()
	defer s.write.Unlock()
	s.reapplyLocked(ctx)
}

// configuration génère la configuration de state, et les options dont elle dépend.
func (s *Service) configuration(state store.Snapshot) ([]byte, caddycfg.Options, error) {
	options, err := s.optionsWith(state)
	if err != nil {
		return nil, options, err
	}
	cfg, err := caddycfg.Build(state.Hosts, state.Streams, options)
	return cfg, options, err
}

// apply charge dans Caddy ce que la base contient.
func (s *Service) apply(ctx context.Context) error {
	state, err := s.store.Snapshot(ctx)
	if err != nil {
		return err
	}
	cfg, options, err := s.configuration(state)
	if err != nil {
		return err
	}
	if err := s.engine.Apply(ctx, cfg); err != nil {
		return err
	}
	pruneSecretFiles(options)
	return nil
}

// reapplyLocked est Reapply quand le verrou d'écriture est déjà tenu.
func (s *Service) reapplyLocked(ctx context.Context) {
	err := s.apply(ctx)
	s.setLastError(err)
	if err != nil {
		log.Printf("configuration non appliquée : %s", s.Secrets.Redact(err.Error()))
	}
}
