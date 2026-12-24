package portal

import (
	"net/http"
	"sync"
	"time"

	"gatewarden/internal/host"
)

// viewTime borne l'âge de ce qui est gardé en mémoire. Un changement fait par
// Gatewarden l'efface aussitôt ; ce délai couvre le reste : une base devenue
// illisible ou modifiée par un autre programme.
const viewTime = time.Second

// view garde les règles et les sessions déjà lues. Caddy interroge le portail
// avant chaque requête, image ou script compris : relire la base à chaque fois
// divisait le débit par dix. Une session refusée n'y entre jamais.
type view struct {
	generation uint64
	born       time.Time
	hosts      sync.Map // identifiant → host.Host
	sites      sync.Map // siteKey → visit
}

// siteKey désigne une session par le cookie d'un site.
type siteKey struct {
	token  string
	hostID int64
}

// view renvoie la mémoire en cours, neuve si la base a changé. Sa génération est
// lue avant toute donnée : une écriture simultanée la périme.
func (p *Portal) view() *view {
	generation, now := p.store.Generation(), p.now()
	v := p.recent.Load()
	if v == nil || v.generation != generation || now.Sub(v.born) >= viewTime || now.Before(v.born) {
		v = &view{generation: generation, born: now}
		p.recent.Store(v)
	}
	return v
}

// host renvoie l'hôte id, ou store.ErrNotFound.
func (v *view) host(r *http.Request, p *Portal, id int64) (host.Host, error) {
	if h, ok := v.hosts.Load(id); ok {
		return h.(host.Host), nil
	}
	h, err := p.store.GetHost(r.Context(), id)
	if err == nil {
		v.hosts.Store(id, h)
	}
	return h, err
}

// site renvoie la session ouverte par le cookie du site id, ou store.ErrNotFound.
func (v *view) site(r *http.Request, p *Portal, id int64) (visit, error) {
	key := siteKey{cookie(r, SiteCookie), id}
	if s, ok := v.sites.Load(key); ok {
		return s.(visit), nil
	}
	s, err := p.siteVisit(r, id)
	if err == nil {
		v.sites.Store(key, s)
	}
	return s, err
}
