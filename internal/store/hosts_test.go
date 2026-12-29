package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"gatewarden/internal/host"
)

// sample renvoie un hôte valide pour les noms donnés.
func sample(domains ...string) *host.Host {
	return &host.Host{Kind: host.KindProxy, Domains: domains, Scheme: "http", TargetHost: "app", TargetPort: 80, TLS: host.TLSACME, HTTP3: true, Enabled: true, Security: host.DefaultSecurity(), Protection: host.DefaultProtection(), Log: host.LogStats}
}

// write exécute fn dans une transaction et renvoie son erreur.
func write(s *Store, fn func(*sql.Tx) error) error { return s.Tx(context.Background(), fn) }

// TestHostRoundTrip : créer, relire, modifier, supprimer.
func TestHostRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	h := sample("b.fr", "a.fr")
	h.Security = host.Security{WAF: host.WAFBlock, WAFBodyMiB: 2, WAFFileMiB: 300, WAFMethods: true, WAFExclusions: []int{920350, 942100}, WAFPaths: []string{"/envoi/"}, CrowdSecPaths: []string{"/blocs/"}}
	if err := write(s, func(tx *sql.Tx) error { return CreateHost(tx, h) }); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetHost(ctx, h.ID)
	if err != nil || !reflect.DeepEqual(got, *h) || got.Version != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	h.TargetPort = 9000
	h.Security = host.Security{WAF: host.WAFObserve, WAFBodyMiB: 3, WAFFileMiB: 400, WAFBinary: true, WAFExclusions: []int{}, WAFPaths: []string{}, CrowdSec: true, CrowdSecPaths: []string{}}
	h.Kind, h.RedirectURL, h.RedirectCode, h.KeepPath = host.KindRedirect, "https://c.fr", 302, true
	h.Page = host.Page{Title: "Fermé", Message: "Retour en mai", HTML: "<p>à moi"}
	if err := write(s, func(tx *sql.Tx) error { return UpdateHost(tx, h) }); err != nil {
		t.Fatal(err)
	}
	all, err := s.ListHosts(ctx)
	if err != nil || len(all) != 1 || all[0].TargetPort != 9000 || all[0].Version != 2 || !reflect.DeepEqual(all[0], *h) {
		t.Fatalf("%+v %v", all, err)
	}
	if err := write(s, func(tx *sql.Tx) error { return DeleteHost(tx, h.ID, h.Version) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetHost(ctx, h.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// Les noms sont libérés.
	if err := write(s, func(tx *sql.Tx) error { return CreateHost(tx, sample("a.fr")) }); err != nil {
		t.Fatal(err)
	}
}

// TestDomainTaken : un nom déjà pris est refusé, à la création comme à la modification.
func TestDomainTaken(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	first, second := sample("a.fr"), sample("b.fr")
	for _, h := range []*host.Host{first, second} {
		if err := write(s, func(tx *sql.Tx) error { return CreateHost(tx, h) }); err != nil {
			t.Fatal(err)
		}
	}
	err := write(s, func(tx *sql.Tx) error { return CreateHost(tx, sample("c.fr", "a.fr")) })
	if !errors.Is(err, ErrDomainTaken) {
		t.Fatalf("création : %v", err)
	}
	second.Domains = []string{"a.fr"}
	if err := write(s, func(tx *sql.Tx) error { return UpdateHost(tx, second) }); !errors.Is(err, ErrDomainTaken) {
		t.Fatalf("modification : %v", err)
	}
	if all, _ := s.ListHosts(context.Background()); len(all) != 2 {
		t.Fatalf("%d hôtes", len(all))
	}
}

// TestStaleUpdate : modifier à partir d'une version périmée est refusé.
func TestStaleUpdate(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	h := sample("a.fr")
	if err := write(s, func(tx *sql.Tx) error { return CreateHost(tx, h) }); err != nil {
		t.Fatal(err)
	}
	old := *h
	if err := write(s, func(tx *sql.Tx) error { return UpdateHost(tx, h) }); err != nil {
		t.Fatal(err)
	}
	if err := write(s, func(tx *sql.Tx) error { return UpdateHost(tx, &old) }); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	old.ID = 999
	if err := write(s, func(tx *sql.Tx) error { return UpdateHost(tx, &old) }); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

// TestSnapshotIsConsistent : une lecture ne mélange pas deux états. Un hôte lu
// désigne toujours un certificat lu.
func TestSnapshotIsConsistent(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	done := make(chan error, 1)
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			c := Certificate{Name: "x", CertPEM: "c", KeyPEM: "k"}
			h := sample("a.fr")
			h.TLS = host.TLSCustom
			err := write(s, func(tx *sql.Tx) error {
				if err := SaveCertificate(tx, &c); err != nil {
					return err
				}
				h.CertificateID = &c.ID
				return CreateHost(tx, h)
			})
			if err == nil {
				err = write(s, func(tx *sql.Tx) error {
					if err := DeleteHost(tx, h.ID, 1); err != nil {
						return err
					}
					return DeleteCertificate(tx, c.ID)
				})
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	for range 2000 {
		state, err := s.Snapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(state.Hosts) != len(state.Certificates) {
			t.Errorf("%d hôte, %d certificat", len(state.Hosts), len(state.Certificates))
			break
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
