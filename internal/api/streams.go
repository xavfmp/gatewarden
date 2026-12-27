package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"gatewarden/internal/connector"
	"gatewarden/internal/host"
	"gatewarden/internal/settings"
	"gatewarden/internal/store"
	"gatewarden/internal/stream"
)

// streamRoutes déclare les streams TCP et UDP.
func (rt *router) streamRoutes() {
	rt.mux.HandleFunc("GET /api/streams", rt.requireUser(rt.listStreams))
	rt.mux.HandleFunc("POST /api/streams", rt.requireUser(rt.createStream))
	rt.mux.HandleFunc("PUT /api/streams/{id}", rt.requireUser(rt.updateStream))
	rt.mux.HandleFunc("DELETE /api/streams/{id}", rt.requireUser(rt.deleteStream))
}

// streamInfo décrit x pour le journal.
func streamInfo(x stream.Stream, detail string) auditInfo {
	if detail == "" {
		detail = fmt.Sprintf("%s %d → %s", x.Protocol, x.ListenPort, net.JoinHostPort(x.TargetHost, strconv.Itoa(x.TargetPort)))
	}
	return auditInfo{Object: x.Name, Detail: detail}
}

// listStreams renvoie les streams et la plage de ports ouverte, null si aucune.
func (rt *router) listStreams(w http.ResponseWriter, r *http.Request, _ store.Session) {
	streams, err := rt.service.store.ListStreams(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	var ports *settings.PortRange
	if rt.config.StreamPorts.Open() {
		ports = &rt.config.StreamPorts
	}
	writeJSON(w, http.StatusOK, map[string]any{"ports": ports, "streams": streams})
}

// readStream lit, normalise et valide un stream saisi.
func (rt *router) readStream(w http.ResponseWriter, r *http.Request) (stream.Stream, bool) {
	var x stream.Stream
	if !readJSON(w, r, &x) {
		return x, false
	}
	x.Normalize()
	errs := x.Validate(rt.config.StreamPorts)
	if len(errs) == 0 {
		if code := rt.adminTarget(r.Context(), x); code != "" {
			errs = []host.FieldError{{Field: "targetHost", Code: code}}
		}
	}
	if len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation", "fields": errs})
		return x, false
	}
	return x, true
}

// adminTarget renvoie un code d'erreur si x mènerait à l'interface
// d'administration, sinon "". Un proxy HTTP se reconnaît à ses en-têtes (voir
// directOnly) ; un stream n'en ajoute aucun, il faut donc l'arrêter à la saisie.
// Même quand un proxy est accepté : le visiteur d'un stream choisirait l'adresse sous
// laquelle ses essais de connexion sont comptés (voir clientIP).
// C'est un garde-fou contre une publication par mégarde : un nom qui changerait
// d'adresse ensuite n'est pas suivi.
func (rt *router) adminTarget(ctx context.Context, x stream.Stream) string {
	if x.Protocol != "tcp" || !x.Enabled {
		return ""
	}
	// L'adresse du port d'administration ne se reconnaît que de ce côté du tunnel.
	if x.ConnectorID == nil {
		if code := rt.staticTarget(ctx, x); code != "" {
			return code
		}
	}
	if rt.reachesAdmin(ctx, x) {
		return "admin_target"
	}
	return ""
}

// staticTarget reconnaît le port de l'interface sur une adresse du conteneur,
// sans s'y connecter.
func (rt *router) staticTarget(ctx context.Context, x stream.Stream) string {
	if x.TargetPort != rt.config.AdminPort {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	targets, err := rt.lookup(ctx, "ip", x.TargetHost)
	if err != nil {
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsNotFound {
			return "" // il ne mène nulle part
		}
		return "target_unverified"
	}
	own, _ := net.InterfaceAddrs() // illisible : restent les adresses de bouclage
	if slices.ContainsFunc(targets, func(ip netip.Addr) bool {
		ip = ip.Unmap()
		return ip.IsLoopback() || ip.IsUnspecified() || slices.ContainsFunc(own, func(a net.Addr) bool {
			p, err := netip.ParsePrefix(a.String())
			return err == nil && p.Addr().Unmap() == ip
		})
	}) {
		return "admin_target"
	}
	return ""
}

// reachesAdmin interroge la sonde de santé à travers la cible : l'interface s'y
// reconnaît quels que soient l'adresse et le port, par exemple ceux que Docker
// publie sur la machine. Une cible muette n'est pas l'interface.
func (rt *router) reachesAdmin(ctx context.Context, x stream.Stream) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	address := net.JoinHostPort(x.TargetHost, strconv.Itoa(x.TargetPort))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/api/health", nil)
	if err != nil {
		return false
	}
	// Transport neuf : ni proxy de l'environnement, ni connexion conservée, ni
	// redirection suivie.
	transport := &http.Transport{DisableKeepAlives: true}
	if route, ok := connector.StreamRoute(x); ok {
		if rt.service.Tunnels == nil {
			return false
		}
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return rt.service.Tunnels.Dial(ctx, route) }
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.Header.Get(instanceHeader) == rt.instance
}

// createStream ajoute un stream.
func (rt *router) createStream(w http.ResponseWriter, r *http.Request, s store.Session) {
	if !rt.config.StreamPorts.Open() {
		fail(w, http.StatusConflict, "streams_disabled")
		return
	}
	x, ok := rt.readStream(w, r)
	if !ok {
		return
	}
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "stream.create", func(tx *sql.Tx) (auditInfo, error) {
		return streamInfo(x, ""), store.CreateStream(tx, &x)
	})
	if err != nil {
		hostError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, x)
}

// updateStream remplace un stream, si la version envoyée est la version courante.
func (rt *router) updateStream(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	x, ok := rt.readStream(w, r)
	if !ok {
		return
	}
	x.ID = id
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "stream.update", func(tx *sql.Tx) (auditInfo, error) {
		old, err := store.StreamIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		return auditInfo{Object: x.Name, Detail: stream.Diff(old, x)}, store.UpdateStream(tx, &x)
	})
	if err != nil {
		hostError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, x)
}

// deleteStream supprime un stream. Les connexions ouvertes vont jusqu'à leur fin.
func (rt *router) deleteStream(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	version, _ := strconv.Atoi(r.URL.Query().Get("version")) // absente : périmée
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "stream.delete", func(tx *sql.Tx) (auditInfo, error) {
		x, err := store.StreamIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		return streamInfo(x, ""), store.DeleteStream(tx, id, version)
	})
	if err != nil {
		hostError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
