package dnsprovider

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"sync"
)

// mask remplace un secret dans un message.
const mask = "•••"

// Redactor efface les secrets connus des textes qui sortent de Gatewarden :
// messages d'erreur et journaux de Caddy.
type Redactor struct {
	mu      sync.RWMutex
	secrets []string // les plus longs d'abord
}

// Add retient des secrets. On n'en oublie aucun : un message tardif peut citer un
// ancien. Les valeurs de moins de 4 caractères rendraient les textes illisibles.
func (r *Redactor) Add(values ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range values {
		if len(v) < 4 {
			continue
		}
		// Forme brute, et formes échappées telles qu'elles apparaissent dans du
		// JSON : les journaux de Caddy, eux, laissent « & < > » tels quels.
		quoted, _ := json.Marshal(v)
		var raw bytes.Buffer
		enc := json.NewEncoder(&raw)
		enc.SetEscapeHTML(false)
		enc.Encode(v) // une chaîne s'encode toujours
		plain := strings.TrimSuffix(raw.String(), "\n")
		for _, form := range []string{v, string(quoted[1 : len(quoted)-1]), plain[1 : len(plain)-1]} {
			if !slices.Contains(r.secrets, form) {
				r.secrets = append(r.secrets, form)
			}
		}
	}
	slices.SortStableFunc(r.secrets, func(a, b string) int { return len(b) - len(a) })
}

// Redact renvoie s sans les secrets.
func (r *Redactor) Redact(s string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, secret := range r.secrets {
		s = strings.ReplaceAll(s, secret, mask)
	}
	return s
}

// Writer renvoie un écrivain qui masque les secrets avant de copier vers w, ligne
// par ligne : un secret coupé entre deux écritures est reconnu.
func (r *Redactor) Writer(w io.Writer) io.Writer { return &redactWriter{r: r, w: w} }

// maxPending borne une ligne en attente de sa fin.
const maxPending = 64 << 10

// redactWriter retient la ligne en cours jusqu'à sa fin.
type redactWriter struct {
	r       *Redactor
	w       io.Writer
	mu      sync.Mutex
	pending []byte
}

// Write n'échoue jamais : la copie des journaux ne doit pas gêner Caddy.
func (rw *redactWriter) Write(p []byte) (int, error) {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	rw.pending = append(rw.pending, p...)
	end := bytes.LastIndexByte(rw.pending, '\n') + 1
	if end == 0 && len(rw.pending) <= maxPending {
		return len(p), nil
	}
	if end == 0 {
		end = len(rw.pending)
	}
	io.WriteString(rw.w, rw.r.Redact(string(rw.pending[:end])))
	rw.pending = append(rw.pending[:0], rw.pending[end:]...)
	return len(p), nil
}
