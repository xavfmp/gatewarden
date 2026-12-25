package auth

import (
	"net/netip"
	"sync"
	"time"
)

// Limite des essais de connexion à l'administration.
const (
	maxAttempts = 5
	window      = 15 * time.Minute
)

// Throttle compte les essais de connexion par adresse. Un essai est compté avant
// la vérification du mot de passe : des essais simultanés ne la contournent pas.
type Throttle struct {
	now      func() time.Time
	max      int
	window   time.Duration
	mu       sync.Mutex
	attempts map[string]*count
}

// count est le nombre d'essais d'une adresse depuis since.
type count struct {
	n     int
	since time.Time
}

// NewThrottle crée un compteur utilisant l'horloge now, avec la limite de
// l'administration.
func NewThrottle(now func() time.Time) *Throttle { return NewLimiter(now, maxAttempts, window) }

// NewLimiter crée un compteur qui permet max essais par clé et par window.
func NewLimiter(now func() time.Time, max int, window time.Duration) *Throttle {
	return &Throttle{now: now, max: max, window: window, attempts: map[string]*count{}}
}

// Allow compte un essai de key et dit s'il est permis.
func (t *Throttle) Allow(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for k, c := range t.attempts { // oublier les fenêtres closes borne la mémoire
		if now.Sub(c.since) >= t.window {
			delete(t.attempts, k)
		}
	}
	c := t.attempts[key]
	if c == nil {
		c = &count{since: now}
		t.attempts[key] = c
	}
	c.n++
	return c.n <= t.max
}

// Exhausted dit si le dernier essai permis de key vient d'être compté : vrai une fois par
// fenêtre.
func (t *Throttle) Exhausted(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.attempts[key]
	return c != nil && c.n == t.max
}

// Reset efface le compte de key, après une connexion réussie.
func (t *Throttle) Reset(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.attempts, key)
}

// IsLocal dit si remoteAddr (« ip:port ») est une adresse de boucle locale ou
// privée.
func IsLocal(remoteAddr string) bool {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()
}
