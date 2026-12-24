// Package portal est le portail d'authentification : il connecte les membres et
// dit à Caddy, requête par requête, qui peut ouvrir un site réservé.
//
// Il n'écoute que sur une socket Unix, dont Caddy est le seul client. Caddy lui
// adresse trois sortes de requêtes, qu'il distingue par l'en-tête HeaderRole :
//
//   - RoleVerify : « ce visiteur peut-il ouvrir ce site ? », avant chaque requête ;
//   - RoleSite : les adresses /.gatewarden/ d'un site réservé ;
//   - RolePortal : le portail lui-même, sur son propre nom.
//
// La connexion se fait sur le portail. Un site reçoit ensuite son propre cookie, en
// échange d'un code à usage unique (voir handoff.go) : ce qu'un site compromis
// apprend ne vaut nulle part ailleurs.
//
// Dans le doute, l'accès est refusé.
package portal

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/store"
)

// En-têtes posés par Caddy, qui écrase ceux du visiteur.
const (
	HeaderRole = "X-Gatewarden-Role"
	HeaderHost = "X-Gatewarden-Host" // identifiant de l'hôte demandé
)

// Rôles d'une requête.
const (
	RoleVerify = "verify"
	RoleSite   = "site"
	RolePortal = "portal"
)

// Cookies. Le préfixe __Host- oblige le navigateur à les réserver à un seul nom,
// en HTTPS : aucun sous-domaine ne peut les lire ni les remplacer.
const (
	PortalCookie = "__Host-gw_portal" // session, sur le portail
	SiteCookie   = "__Host-gw_site"   // session, sur un site
	StateCookie  = "__Host-gw_state"  // lie l'aller-retour par le portail au navigateur
)

// Config rassemble ce dont le portail dépend.
type Config struct {
	Now       func() time.Time // nil : l'heure réelle
	Static    fs.FS            // page du portail et ses fichiers ; nil : aucun
	Directory Directory        // annuaire ; nil : aucun
}

// Portal est le portail, un http.Handler.
type Portal struct {
	store      *store.Store
	now        func() time.Time
	byAddress  *auth.Throttle
	byAccount  *auth.Throttle
	passwords  *auth.Pool
	codes      *codes
	challenges *challenges
	recent     atomic.Pointer[view]
	directory  Directory
	checks     checks
	failTime   time.Duration  // durée minimale d'un refus quand un annuaire est en service
	mux        *http.ServeMux // rôle RolePortal
	server     *http.Server
}

// New crée un portail sur la base s.
func New(s *store.Store, c Config) *Portal {
	if c.Now == nil {
		c.Now = time.Now
	}
	p := &Portal{
		store: s, now: c.Now,
		byAddress: auth.NewLimiter(c.Now, 5, 15*time.Minute),
		byAccount: auth.NewLimiter(c.Now, 20, time.Hour),
		// À part de l'administration : un portail assailli ne la bloque pas.
		passwords:  auth.NewPool(2, 16),
		codes:      newCodes(c.Now),
		challenges: newChallenges(c.Now),
		directory:  c.Directory,
		checks:     checks{until: map[int64]time.Time{}},
		failTime:   time.Second,
		mux:        http.NewServeMux(),
	}
	p.server = &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
	p.mux.HandleFunc("GET /go", p.goTo)
	p.mux.HandleFunc("POST /api/login", p.login)
	p.mux.HandleFunc("POST /api/logout", p.withSession(p.logout))
	p.mux.HandleFunc("GET /api/me", p.withSession(p.me))
	p.mux.HandleFunc("GET /api/account", p.withSession(p.account))
	p.mux.HandleFunc("POST /api/account/password", p.withRecent(p.changePassword))
	p.mux.HandleFunc("POST /api/account/sessions/close", p.withSession(p.closeOthers))
	p.mux.HandleFunc("POST /api/invite", p.invite)
	p.mux.HandleFunc("POST /api/invite/password", p.invitePassword)
	p.mux.HandleFunc("POST /api/passkeys/register/begin", p.enroll(p.registerBegin))
	p.mux.HandleFunc("POST /api/passkeys/register/finish", p.enroll(p.registerFinish))
	p.mux.HandleFunc("POST /api/passkeys/login/begin", p.loginBegin)
	p.mux.HandleFunc("POST /api/passkeys/login/finish", p.loginFinish)
	p.mux.HandleFunc("PATCH /api/passkeys/{id}", p.withRecent(p.renamePasskey))
	p.mux.HandleFunc("DELETE /api/passkeys/{id}", p.withRecent(p.deletePasskey))
	p.mux.HandleFunc("GET /", static(c.Static))
	return p
}

// Serve répond sur la socket Unix path jusqu'à Close.
func (p *Portal) Serve(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return err
	}
	if err := p.server.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Close arrête le portail et coupe les connexions que Caddy garde ouvertes : sans
// cela il continuerait de répondre.
func (p *Portal) Close() error { return p.server.Close() }

// ServeHTTP répond selon le rôle donné par Caddy ; sans rôle connu, 404.
func (p *Portal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Header.Get(HeaderRole) {
	case RoleVerify:
		p.verify(w, r)
	case RoleSite:
		p.site(w, r)
	case RolePortal:
		secure(w.Header())
		p.mux.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

// hostID renvoie l'identifiant de l'hôte annoncé par Caddy, 0 s'il manque.
func hostID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.Header.Get(HeaderHost), 10, 64)
	return id
}

// siteName renvoie le nom de domaine demandé, sans port.
func siteName(r *http.Request) string {
	name := r.Header.Get("X-Forwarded-Host")
	if h, _, err := net.SplitHostPort(name); err == nil {
		name = h
	}
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// clientKey renvoie ce qui identifie le visiteur pour compter ses essais : son
// adresse, ou son réseau /64 en IPv6, où changer d'adresse ne coûte rien.
func clientKey(r *http.Request) string {
	text := r.Header.Get("X-Forwarded-For")
	a, err := netip.ParseAddr(text)
	if err != nil {
		return text
	}
	if a = a.Unmap(); a.Is6() {
		if prefix, err := a.WithZone("").Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return a.String()
}

// setCookie pose un cookie du portail. maxAge 0 : jusqu'à la fermeture du
// navigateur ; négatif : effacé.
func setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

// cookie renvoie la valeur du cookie name, ou "".
func cookie(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

// writeJSON envoie v avec le code status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// fail envoie une erreur ; code est une clé de traduction.
func fail(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

// internalError journalise err et répond 503 : rien n'a été accordé.
func internalError(w http.ResponseWriter, err error) {
	log.Printf("portail : %v", err)
	fail(w, http.StatusServiceUnavailable, "unavailable")
}

// readJSON lit une petite requête JSON ; en cas d'échec, la réponse est écrite.
func readJSON(w http.ResponseWriter, r *http.Request, into any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(into); err != nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return false
	}
	return true
}
