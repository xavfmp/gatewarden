package api

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"gatewarden/internal/caddycfg"
	"gatewarden/internal/engine"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// fakeEngine retient les configurations reçues ; reject les fait refuser.
type fakeEngine struct {
	mu      sync.Mutex
	configs []string
	reject  string
	lose    bool // le prochain chargement réussit mais sa réponse se perd
}

// Apply enregistre cfg, ou la refuse avec le message reject.
func (f *fakeEngine) Apply(_ context.Context, cfg []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reject != "" {
		return &engine.RejectedError{Message: f.reject}
	}
	f.configs = append(f.configs, string(cfg))
	if f.lose {
		f.lose = false
		return errors.New("réponse perdue")
	}
	return nil
}

// Running simule un Caddy en marche.
func (f *fakeEngine) Running() bool { return true }

// last renvoie la dernière configuration acceptée.
func (f *fakeEngine) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.configs) == 0 {
		return ""
	}
	return f.configs[len(f.configs)-1]
}

// newService prépare un service sur une base neuve et un faux moteur.
func newService(t *testing.T) (*Service, *fakeEngine) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	f := &fakeEngine{}
	return NewService(db, f, caddycfg.Options{AdminSocket: "/x.sock", DataDir: "/data", PortalSocket: "/p.sock"}), f
}

// TestReapplyFromStore : au démarrage, la configuration vient de la base.
func TestReapplyFromStore(t *testing.T) {
	s, f := newService(t)
	ctx := context.Background()
	err := s.store.Tx(ctx, func(tx *sql.Tx) error {
		return store.CreateHost(tx, &host.Host{Kind: host.KindProxy, Domains: []string{"a.fr"}, Scheme: "http", TargetHost: "app", TargetPort: 80, TLS: host.TLSInternal, Enabled: true})
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Reapply(ctx)
	if !strings.Contains(f.last(), `"a.fr"`) || s.LastError() != "" {
		t.Fatalf("%q %q", f.last(), s.LastError())
	}
}

// TestReapplyRejected : un refus au démarrage est retenu pour l'interface, puis
// effacé par un chargement réussi.
func TestReapplyRejected(t *testing.T) {
	s, f := newService(t)
	f.reject = "boum"
	s.Reapply(context.Background())
	if !strings.Contains(s.LastError(), "boum") {
		t.Fatal(s.LastError())
	}
	f.reject = ""
	s.Reapply(context.Background())
	if s.LastError() != "" {
		t.Fatal(s.LastError())
	}
}
