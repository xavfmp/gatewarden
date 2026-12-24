package api

import (
	"context"
	"log"
	"net"
	"sync"

	"gatewarden/internal/caddycfg"
	"gatewarden/internal/connector"
	"gatewarden/internal/dnsprovider"
	"gatewarden/internal/store"
	"gatewarden/internal/tunnel"
)

// Engine est ce que le service attend du moteur (voir engine.Engine).
type Engine interface {
	Apply(ctx context.Context, cfg []byte) error
	Running() bool
}

// Tunnels est ce que l'API attend des tunnels (voir tunnel.Gateway).
type Tunnels interface {
	Port() int
	Err() error
	Open(routes []connector.Route) (map[connector.Route]string, error)
	Apply(tunnel.State) error
	Status() map[int64]tunnel.Status
	Dial(ctx context.Context, r connector.Route) (net.Conn, error)
}

// Service applique les changements : la base d'abord, puis Caddy.
type Service struct {
	store   *store.Store
	engine  Engine
	options caddycfg.Options
	// Secrets masque les identifiants DNS, les clés privées importées et la clé de CrowdSec dans les messages et les journaux.
	Secrets *dnsprovider.Redactor

	// Tunnels mène aux connecteurs ; à régler avant le premier Reapply. Nil : aucun
	// site ne peut passer par un connecteur.
	Tunnels Tunnels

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
	// Les nouvelles portes s'ouvrent avant que Caddy ne les emploie ; les anciennes ne se
	// ferment qu'ensuite (applyTunnels).
	if routes := connector.Routes(state.Hosts, state.Streams); s.Tunnels != nil && len(routes) > 0 {
		if options.Remote, err = s.Tunnels.Open(routes); err != nil {
			return nil, options, err
		}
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
	err = s.engine.Apply(ctx, cfg)
	s.applyTunnels(state)
	if err != nil {
		return err
	}
	pruneSecretFiles(options)
	return nil
}

// applyTunnels met les tunnels dans l'état de la base. Un échec, port déjà pris par
// exemple, ne touche que les sites distants : l'interface le montre (voir Tunnels.Err).
func (s *Service) applyTunnels(state store.Snapshot) {
	if s.Tunnels == nil {
		return
	}
	// Confiées au masque des journaux, sous les deux formes où un message les citerait.
	if len(state.Connectors) > 0 {
		s.Secrets.Add(state.ConnectorSettings.Private.Encode(), state.ConnectorSettings.Private.Hex())
	}
	for _, c := range state.Connectors {
		s.Secrets.Add(c.Shared.Encode(), c.Shared.Hex())
	}
	if err := s.Tunnels.Apply(tunnel.State{Key: state.ConnectorSettings.Private, Connectors: state.Connectors,
		Routes: connector.Routes(state.Hosts, state.Streams)}); err != nil {
		log.Printf("connecteurs : %v", err)
	}
}

// reapplyLocked est Reapply quand le verrou d'écriture est déjà tenu.
func (s *Service) reapplyLocked(ctx context.Context) {
	err := s.apply(ctx)
	s.setLastError(err)
	if err != nil {
		log.Printf("configuration non appliquée : %s", s.Secrets.Redact(err.Error()))
	}
}
