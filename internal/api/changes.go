package api

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"gatewarden/internal/caddycfg"
	"gatewarden/internal/engine"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// auditInfo dit sur quoi porte un changement et ce qu'il modifie.
type auditInfo struct{ Object, Detail string }

// hostInfo nomme h par ses domaines.
func hostInfo(h host.Host, detail string) auditInfo {
	return auditInfo{Object: strings.Join(h.Domains, ", "), Detail: detail}
}

// change exécute un changement en tout ou rien : mutate écrit dans la
// base, la configuration qui en résulte est chargée dans Caddy, puis le tout est
// journalisé et validé. Si Caddy refuse, la base n'est pas modifiée. mutate
// renvoie ce qu'il faut écrire dans le journal.
func (s *Service) change(ctx context.Context, at time.Time, user, action string, mutate func(*sql.Tx) (auditInfo, error)) error {
	s.write.Lock()
	defer s.write.Unlock()
	// Un navigateur fermé en cours de route ne doit pas laisser Caddy et la base
	// en désaccord.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()

	var sent bool // Caddy a peut-être la nouvelle configuration
	var options caddycfg.Options
	var state store.Snapshot
	err := s.store.Tx(ctx, func(tx *sql.Tx) error {
		info, err := mutate(tx)
		if err != nil {
			return err
		}
		if state, err = store.SnapshotIn(ctx, tx); err != nil {
			return err
		}
		var cfg []byte
		if cfg, options, err = s.configuration(state); err != nil {
			return err
		}
		sent = true
		if err := s.engine.Apply(ctx, cfg); err != nil {
			// Un refus est sûr : l'ancienne configuration est restée.
			var rejected *engine.RejectedError
			if sent = !errors.As(err, &rejected); !sent {
				// Caddy peut citer un jeton dans son message.
				rejected.Message = s.Secrets.Redact(rejected.Message)
			}
			return err
		}
		return store.AddAudit(tx, at, user, action, info.Object, info.Detail)
	})
	switch {
	case err == nil:
		s.setLastError(nil)
		s.applyTunnels(state)
		pruneSecretFiles(options)
	case sent:
		// La base n'a rien gardé mais Caddy a pu charger le changement. Le délai
		// ci-dessus est peut-être épuisé : il en faut un neuf.
		restore, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		s.reapplyLocked(restore)
	default:
		// Les portes ouvertes pour un changement refusé n'ont plus lieu d'être.
		if before, err := s.store.Snapshot(ctx); err == nil {
			s.applyTunnels(before)
		}
	}
	return err
}
