package tunnel

import (
	"io"
	"sync"
)

// connSet retient des connexions ouvertes, pour pouvoir les fermer toutes.
type connSet struct {
	mu    sync.Mutex
	conns map[io.Closer]struct{}
}

// add retient c. Renvoie ce qu'il faut appeler quand c est finie.
func (s *connSet) add(c io.Closer) (remove func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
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

// size compte les connexions retenues.
func (s *connSet) size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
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
