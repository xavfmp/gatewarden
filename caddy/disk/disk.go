// Package disk ajoute à Caddy un handler qui empêche les envois de fichiers de remplir
// le disque. Le pare-feu applicatif écrit ces envois dans TMPDIR le temps de les analyser :
// des envois volontairement jamais finis s'y accumuleraient, sur le disque qui porte
// aussi la base et les certificats.
package disk

import (
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() { caddy.RegisterModule(Guard{}) }

// step est le nombre d'octets reçus entre deux mesures de la place libre.
const step = 1 << 20

// pending compte les octets reçus par tous les envois en cours, arrondis à step. Une fois un
// envoi complet, Coraza recopie ses fichiers à part : il faut donc encore autant de place.
var pending atomic.Uint64

// errFull interrompt un envoi.
var errFull = errors.New("espace disque réservé : envoi refusé")

// Guard est le module http.handlers.gatewarden_disk, à placer juste avant le pare-feu.
type Guard struct {
	// Reserve est la place, en octets, que les envois doivent laisser libre.
	Reserve uint64 `json:"reserve"`
}

// CaddyModule déclare le module à Caddy.
func (Guard) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.gatewarden_disk", New: func() caddy.Module { return new(Guard) }}
}

var _ caddyhttp.MiddlewareHandler = (*Guard)(nil)

// ServeHTTP surveille le corps des formulaires multipart, seuls à passer par le disque.
// Refusé, un envoi reçoit une erreur 507.
func (g *Guard) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	kind := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if r.Body == nil || r.Body == http.NoBody || !strings.HasPrefix(kind, "multipart/") {
		return next.ServeHTTP(w, r)
	}
	b := &body{ReadCloser: r.Body, reserve: g.Reserve}
	r.Body = b
	// Coraza efface ses copies avant de rendre la main.
	defer func() { pending.Add(-b.counted) }()
	err := next.ServeHTTP(w, r)
	if err != nil && b.full {
		return caddyhttp.Error(http.StatusInsufficientStorage, errFull)
	}
	return err
}

// body est un corps dont la lecture échoue quand la réserve est atteinte.
type body struct {
	io.ReadCloser
	reserve uint64
	left    int    // octets à lire avant la prochaine mesure
	counted uint64 // part de cet envoi dans pending
	full    bool
}

func (b *body) Read(p []byte) (int, error) {
	if b.left <= 0 {
		// Compté avant la mesure : des envois simultanés ne se croient pas seuls.
		b.counted += step
		needed := b.reserve + pending.Add(step)
		if free, ok := available(os.TempDir()); ok && free < needed {
			b.full = true
		}
		b.left = step
	}
	if b.full {
		return 0, errFull
	}
	n, err := b.ReadCloser.Read(p)
	b.left -= n
	return n, err
}

// available renvoie la place libre du disque qui porte dir. Sans mesure, rien n'est refusé.
func available(dir string) (uint64, bool) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return 0, false
	}
	return s.Bavail * uint64(s.Frsize), true
}
