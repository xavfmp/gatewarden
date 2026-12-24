package api

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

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
	if len(errs) == 0 && rt.reachesAdmin(r.Context(), x) {
		errs = []host.FieldError{{Field: "targetHost", Code: "admin_target"}}
	}
	if len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation", "fields": errs})
		return x, false
	}
	return x, true
}

// reachesAdmin dit si x mènerait à l'interface d'administration. Un proxy HTTP se
// reconnaît à ses en-têtes (voir directOnly) ; un stream n'en ajoute aucun, il
// faut donc l'arrêter à la saisie. C'est un garde-fou contre une publication par
// mégarde : un nom qui changerait d'adresse ensuite n'est pas suivi.
func (rt *router) reachesAdmin(ctx context.Context, x stream.Stream) bool {
	if rt.config.AllowProxied || x.Protocol != "tcp" || x.TargetPort != rt.config.AdminPort {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	targets, err := net.DefaultResolver.LookupNetIP(ctx, "ip", x.TargetHost)
	if err != nil {
		return false // nom inconnu : il ne mène nulle part
	}
	own, _ := net.InterfaceAddrs() // illisible : restent les adresses de bouclage
	return slices.ContainsFunc(targets, func(ip netip.Addr) bool {
		ip = ip.Unmap()
		return ip.IsLoopback() || ip.IsUnspecified() || slices.ContainsFunc(own, func(a net.Addr) bool {
			p, err := netip.ParsePrefix(a.String())
			return err == nil && p.Addr().Unmap() == ip
		})
	})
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
