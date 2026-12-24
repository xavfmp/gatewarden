package auth

import (
	"testing"
	"time"
)

// TestPassword : le bon mot de passe passe, les autres non, et deux empreintes
// du même mot de passe diffèrent.
func TestPassword(t *testing.T) {
	a, b := HashPassword("correct horse battery"), HashPassword("correct horse battery")
	if a == b {
		t.Fatal("sel absent")
	}
	if !VerifyPassword(a, "correct horse battery") || VerifyPassword(a, "autre chose entière") || VerifyPassword("n'importe quoi", "x") {
		t.Fatal("vérification fausse")
	}
}

// TestThrottle : cinq essais par adresse et par quart d'heure ; un succès remet à zéro.
func TestThrottle(t *testing.T) {
	now := time.Unix(1000, 0)
	th := NewThrottle(func() time.Time { return now })
	for i := range 5 {
		if !th.Allow("a") {
			t.Fatalf("essai %d refusé", i)
		}
	}
	if th.Allow("a") || !th.Allow("b") {
		t.Fatal("limite mal appliquée")
	}
	now = now.Add(16 * time.Minute)
	if !th.Allow("a") {
		t.Fatal("la limite n'expire pas")
	}
	for range 4 {
		th.Allow("a")
	}
	th.Reset("a")
	if !th.Allow("a") {
		t.Fatal("Reset sans effet")
	}
}

// TestIsLocal : seules les adresses locales ou privées sont acceptées.
func TestIsLocal(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:5": true, "[::1]:5": true, "192.168.1.9:5": true, "172.17.0.1:5": true, "10.0.0.1:5": true,
		"[fd00::2]:5": true, "[::ffff:192.168.0.2]:5": true, "8.8.8.8:5": false, "[2001:db8::1]:5": false, "": false,
	} {
		if IsLocal(addr) != want {
			t.Errorf("%q : %t", addr, !want)
		}
	}
}

// TestLimiter : nombre d'essais et durée se choisissent.
func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(func() time.Time { return now }, 2, time.Minute)
	if !l.Allow("a") || !l.Allow("a") || l.Allow("a") {
		t.Fatal("limite mal appliquée")
	}
	now = now.Add(time.Minute)
	if !l.Allow("a") {
		t.Fatal("la limite n'expire pas")
	}
}
