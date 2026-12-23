package api

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"gatewarden/internal/caddycfg"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// change exécute un changement d'hôte en tout ou rien : mutate écrit dans la
// base, la configuration qui en résulte est chargée dans Caddy, puis le tout est
// journalisé et validé. Si Caddy refuse, la base n'est pas modifiée. mutate
// renvoie les domaines concernés, pour le journal.
func (s *Service) change(ctx context.Context, at time.Time, user, action string, mutate func(*sql.Tx) (*host.ProxyHost, error)) error {
	s.write.Lock()
	defer s.write.Unlock()
	// Un navigateur fermé en cours de route ne doit pas laisser Caddy et la base
	// en désaccord.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()

	applied := false
	err := s.store.Tx(ctx, func(tx *sql.Tx) error {
		h, err := mutate(tx)
		if err != nil {
			return err
		}
		hosts, err := store.HostsIn(ctx, tx)
		if err != nil {
			return err
		}
		cfg, err := caddycfg.Build(hosts, s.options)
		if err != nil {
			return err
		}
		if err := s.engine.Apply(ctx, cfg); err != nil {
			return err
		}
		applied = true
		domains := strings.Join(h.Domains, ", ")
		return store.AddAudit(tx, at, user, action, domains, domains)
	})
	switch {
	case err == nil:
		s.setLastError(nil)
	case applied:
		// Caddy a la nouvelle configuration mais la base ne l'a pas gardée.
		s.reapplyLocked(ctx)
	}
	return err
}
