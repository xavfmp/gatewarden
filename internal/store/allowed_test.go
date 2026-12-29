package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"gatewarden/internal/host"
)

// TestAllowed : les adresses jamais bannies s'ajoutent, se lisent avec l'état et se retirent.
func TestAllowed(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	if list, err := s.Allowed(ctx); err != nil || list == nil || len(list) != 0 {
		t.Fatal(list, err)
	}
	a := host.AllowedAddress{Address: "192.0.2.7", Note: "Maison"}
	add := func(a *host.AllowedAddress) error {
		return write(s, func(tx *sql.Tx) error { return AddAllowed(tx, a) })
	}
	if err := add(&a); err != nil || a.ID == 0 {
		t.Fatal(a, err)
	}
	if err := add(&host.AllowedAddress{Address: "192.0.2.7"}); !errors.Is(err, ErrAddressTaken) {
		t.Error("doublon :", err)
	}
	if state, err := s.Snapshot(ctx); err != nil || len(state.Allowed) != 1 || state.Allowed[0] != a {
		t.Error(state.Allowed, err)
	}
	remove := func() (got host.AllowedAddress, err error) {
		err = write(s, func(tx *sql.Tx) error { got, err = DeleteAllowed(tx, a.ID); return err })
		return got, err
	}
	if got, err := remove(); err != nil || got != a {
		t.Error(got, err)
	}
	if _, err := remove(); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	for i := range MaxAllowed {
		if err := add(&host.AllowedAddress{Address: "10.0.0." + string(rune('a'+i%26)) + string(rune('a'+i/26))}); err != nil {
			t.Fatal(err)
		}
	}
	if err := add(&a); !errors.Is(err, ErrTooManyAllowed) {
		t.Error("trop d'adresses :", err)
	}
}
