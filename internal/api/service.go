package api

import (
	"context"
	"log"
	"sync"

	"gatewarden/internal/caddycfg"
	"gatewarden/internal/dnsprovider"
	"gatewarden/internal/host"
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
	// Secrets masque les identifiants DNS dans les messages et les journaux.
	Secrets *dnsprovider.Redactor

	write sync.Mutex // un seul changement de configuration à la fois

	mu        sync.Mutex
	lastError string // dernier échec de chargement, affiché dans l'interface
}

// NewService assemble la base, le moteur et les options de génération.
func NewService(s *store.Store, e Engine, o caddycfg.Options) *Service {
	return &Service{store: s, engine: e, options: o, Secrets: &dnsprovider.Redactor{}}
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

// apply génère la configuration de hosts et la charge dans Caddy.
func (s *Service) apply(ctx context.Context, hosts []host.ProxyHost) error {
	accounts, err := s.store.ListDNSAccounts(ctx)
	if err != nil {
		return err
	}
	options, err := s.optionsWith(accounts)
	if err != nil {
		return err
	}
	cfg, err := caddycfg.Build(hosts, options)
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
	hosts, err := s.store.ListHosts(ctx)
	if err == nil {
		err = s.apply(ctx, hosts)
	}
	s.setLastError(err)
	if err != nil {
		log.Printf("configuration non appliquée : %s", s.Secrets.Redact(err.Error()))
	}
}
