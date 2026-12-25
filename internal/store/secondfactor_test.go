package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// factorBase est une base avec deux comptes, ayant chacun deux sessions ouvertes.
func factorBase(t *testing.T) *Store {
	t.Helper()
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	change(t, s, func(tx *sql.Tx) error {
		for i, email := range []string{"a@b.fr", "c@d.fr"} {
			if _, err := CreateUser(tx, email, "x"); err != nil {
				return err
			}
			for _, token := range []string{"1", "2"} {
				if err := CreateSession(tx, email+token, int64(i+1), "c", time.Unix(1, 0), time.Unix(1000, 0)); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return s
}

// change exécute fn dans une transaction qui doit réussir.
func change(t *testing.T, s *Store, fn func(*sql.Tx) error) {
	t.Helper()
	if err := s.Tx(t.Context(), fn); err != nil {
		t.Fatal(err)
	}
}

// TestSecondFactor : l'activer ferme les autres sessions du compte, et de lui seul ; le
// retirer emporte les codes de secours ; l'exiger se voit dans chaque session.
func TestSecondFactor(t *testing.T) {
	s := factorBase(t)
	at := time.Unix(10, 0)
	if got, err := s.Session(t.Context(), "a@b.fr1", at); err != nil || got.SecondFactor || got.Required || got.MustEnroll() || got.UserID != 1 {
		t.Fatal(got, err)
	}
	enable := func(tx *sql.Tx) error {
		return EnableSecondFactor(tx, 1, SecondFactor{Secret: "clé", LastStep: 7}, []string{"h1", "h2"}, "a@b.fr1")
	}
	change(t, s, enable)
	if err := s.Tx(t.Context(), enable); !errors.Is(err, ErrFactorExists) {
		t.Fatal(err)
	}
	if got, err := s.Session(t.Context(), "a@b.fr1", at); err != nil || !got.SecondFactor || got.RecoveryCodes != 2 {
		t.Fatal(got, err)
	}
	if _, err := s.Session(t.Context(), "a@b.fr2", at); !errors.Is(err, ErrNotFound) {
		t.Fatal("autre session gardée")
	}
	change(t, s, func(tx *sql.Tx) error { return RequireSecondFactor(tx, true) })
	if got, err := s.Session(t.Context(), "c@d.fr2", at); err != nil || !got.MustEnroll() || got.RecoveryCodes != 0 {
		t.Fatal(got, err)
	}
	if got, _ := s.Session(t.Context(), "a@b.fr1", at); got.MustEnroll() {
		t.Fatal("déjà active")
	}
	users, err := s.ListUsers(t.Context())
	if err != nil || len(users) != 2 || !users[0].SecondFactor || users[1].SecondFactor {
		t.Fatal(users, err)
	}
	change(t, s, func(tx *sql.Tx) error { return DisableSecondFactor(tx, 1, "") })
	var left int
	if s.db.QueryRow("SELECT count(*) FROM recovery_codes").Scan(&left); left != 0 {
		t.Fatal("codes de secours gardés")
	}
	if _, err := s.Session(t.Context(), "a@b.fr1", at); !errors.Is(err, ErrNotFound) {
		t.Fatal("session gardée")
	}
	if err := s.Tx(t.Context(), func(tx *sql.Tx) error { return DisableSecondFactor(tx, 1, "") }); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

// TestRecoveryCodeOnce : un code de secours envoyé deux fois en même temps ne sert qu'une
// fois, et seulement à son compte.
func TestRecoveryCodeOnce(t *testing.T) {
	s := factorBase(t)
	change(t, s, func(tx *sql.Tx) error {
		return EnableSecondFactor(tx, 1, SecondFactor{Secret: "clé"}, []string{"h1", "h2"}, "")
	})
	if err := s.Tx(t.Context(), func(tx *sql.Tx) error { _, err := UseRecoveryCode(tx, 2, "h1"); return err }); !errors.Is(err, ErrCodeInvalid) {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make([]error, 8)
	for i := range results {
		wg.Go(func() {
			results[i] = s.Tx(t.Context(), func(tx *sql.Tx) error {
				left, err := UseRecoveryCode(tx, 1, "h1")
				if err == nil && left != 1 {
					t.Error("reste", left)
				}
				return err
			})
		})
	}
	wg.Wait()
	accepted := 0
	for _, err := range results {
		if err == nil {
			accepted++
		} else if !errors.Is(err, ErrCodeInvalid) {
			t.Error(err)
		}
	}
	if accepted != 1 {
		t.Fatalf("accepté %d fois", accepted)
	}
}
