package tunnel

import (
	"io"
	"sync"
)

// connSet retient des connexions ouvertes, pour pouvoir les fermer toutes.
type connSet struct {
	mu    sync.Mutex
	conns map[io.Closer]struct{}
	ended bool
}

// add retient c. Renvoie ce qu'il faut appeler quand c est finie. Après end, c est
// fermée aussitôt.
func (s *connSet) add(c io.Closer) (remove func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		go c.Close() // sans retenir le verrou
		return func() {}
	}
	if s.conns == nil {
		s.conns = map[io.Closer]struct{}{}
	}
	s.conns[c] = struct{}{}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.conns, c)
	}
}

// closeAll ferme toutes les connexions retenues.
func (s *connSet) closeAll() {
	s.mu.Lock()
	conns := s.conns
	s.conns = nil
	s.mu.Unlock()
	for c := range conns {
		c.Close()
	}
}

// end ferme toutes les connexions, et celles qui viendraient encore.
func (s *connSet) end() {
	s.mu.Lock()
	s.ended = true
	s.mu.Unlock()
	s.closeAll()
}
