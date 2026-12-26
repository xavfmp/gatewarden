package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"gatewarden/internal/caddycfg"
	"gatewarden/internal/engine"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// hostRoutes déclare les hôtes, le journal d'audit et l'état.
func (rt *router) hostRoutes() {
	rt.mux.HandleFunc("GET /api/hosts", rt.requireUser(rt.listHosts))
	rt.mux.HandleFunc("POST /api/hosts", rt.requireUser(rt.createHost))
	rt.mux.HandleFunc("GET /api/hosts/{id}", rt.requireUser(rt.getHost))
	rt.mux.HandleFunc("PUT /api/hosts/{id}", rt.requireUser(rt.updateHost))
	rt.mux.HandleFunc("DELETE /api/hosts/{id}", rt.requireUser(rt.deleteHost))
	rt.mux.HandleFunc("POST /api/notfound/page", rt.requireUser(rt.notFoundPage))
	rt.mux.HandleFunc("GET /api/audit", rt.requireUser(rt.audit))
	rt.mux.HandleFunc("GET /api/status", rt.requireUser(rt.status))
}

// hostError traduit une erreur de changement en réponse.
func hostError(w http.ResponseWriter, err error) {
	var rejected *engine.RejectedError
	var invalid errInvalid
	switch {
	case errors.As(err, &invalid):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation", "fields": []host.FieldError(invalid)})
	case errors.Is(err, store.ErrNoCertificate):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation",
			"fields": []host.FieldError{{Field: "certificateId", Code: "invalid"}}})
	case errors.Is(err, store.ErrNoAccount):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation",
			"fields": []host.FieldError{{Field: "dnsAccountId", Code: "invalid"}}})
	case errors.Is(err, store.ErrNoConnector):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation",
			"fields": []host.FieldError{{Field: "connectorId", Code: "invalid"}}})
	case errors.As(err, &rejected):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "config_rejected", "detail": rejected.Message})
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found")
	case errors.Is(err, store.ErrDomainTaken):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "domain_taken", "detail": err.Error()})
	case errors.Is(err, store.ErrPortTaken):
		fail(w, http.StatusConflict, "port_taken")
	case errors.Is(err, errPortalInUse):
		fail(w, http.StatusConflict, "portal_in_use")
	case errors.Is(err, store.ErrStale):
		fail(w, http.StatusConflict, "stale")
	default:
		internalError(w, err)
	}
}

// readHost lit, normalise et valide un hôte saisi.
func readHost(w http.ResponseWriter, r *http.Request) (host.Host, bool) {
	var h host.Host
	if !readJSON(w, r, &h) {
		return h, false
	}
	h.Normalize()
	if errs := h.Validate(); len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation", "fields": errs})
		return h, false
	}
	return h, true
}

// notFoundPage renvoie la page que montrerait un domaine en 404, sans rien enregistrer :
// pour l'aperçu, et comme point de départ d'une page à soi.
func (rt *router) notFoundPage(w http.ResponseWriter, r *http.Request, _ store.Session) {
	var page host.Page
	if readJSON(w, r, &page) {
		writeJSON(w, http.StatusOK, map[string]string{"html": caddycfg.NotFoundPage(page)})
	}
}

// pathID lit l'identifiant de l'URL ; répond 404 s'il n'en est pas un.
func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, http.StatusNotFound, "not_found")
		return 0, false
	}
	return id, true
}

// listHosts renvoie tous les hôtes.
func (rt *router) listHosts(w http.ResponseWriter, r *http.Request, _ store.Session) {
	hosts, err := rt.service.store.ListHosts(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, hosts)
}

// getHost renvoie un hôte.
func (rt *router) getHost(w http.ResponseWriter, r *http.Request, _ store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	h, err := rt.service.store.GetHost(r.Context(), id)
	if err != nil {
		hostError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h)
}

// errPortalInUse : le portail ne peut pas partir tant qu'un site en dépend.
var errPortalInUse = errors.New("portail utilisé par un site")

// checkHost refuse un hôte qui ne va pas avec le reste de la base, où il vient
// d'être écrit : certificat importé inadapté, redirection en boucle, site réservé
// sans portail ou membre inconnu.
func checkHost(ctx context.Context, tx *sql.Tx, h host.Host) error {
	state, err := store.SnapshotIn(ctx, tx)
	if err != nil {
		return err
	}
	if errs := host.PortalErrors(h, state.Hosts); errs != nil {
		return errInvalid(errs)
	}
	for _, id := range h.AccessMembers {
		if _, err := store.MemberIn(ctx, tx, id); errors.Is(err, store.ErrNotFound) {
			return errInvalid{{Field: "accessMembers", Code: "invalid"}}
		} else if err != nil {
			return err
		}
	}
	if name := h.WildcardTarget(); name != "" {
		served := slices.ContainsFunc(state.Hosts, func(x host.Host) bool { return x.Enabled && slices.Contains(x.Domains, name) })
		if !served {
			return errInvalid{{Field: "redirectUrl", Code: "redirect_loop"}}
		}
	}
	return checkHostCertificate(ctx, tx, h)
}

// createHost ajoute un hôte.
func (rt *router) createHost(w http.ResponseWriter, r *http.Request, s store.Session) {
	h, ok := readHost(w, r)
	if !ok {
		return
	}
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "host.create", func(tx *sql.Tx) (auditInfo, error) {
		if err := store.CreateHost(tx, &h); err != nil {
			return auditInfo{}, err
		}
		return hostInfo(h, ""), checkHost(r.Context(), tx, h)
	})
	if err != nil {
		hostError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, h)
}

// updateHost remplace un hôte, si la version envoyée est la version courante.
func (rt *router) updateHost(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	h, ok := readHost(w, r)
	if !ok {
		return
	}
	h.ID = id
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "host.update", func(tx *sql.Tx) (auditInfo, error) {
		old, err := store.HostIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		if err := store.UpdateHost(tx, &h); err != nil {
			return auditInfo{}, err
		}
		if err := closeLostPortal(tx, old, h.Kind, h.Domains); err != nil {
			return auditInfo{}, err
		}
		return hostInfo(h, host.Diff(old, h)), checkHost(r.Context(), tx, h)
	})
	if err != nil {
		hostError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h)
}

// closeLostPortal déconnecte tous les membres si le portail old perd un de ses noms : les
// navigateurs y envoient encore leur cookie, et un autre serveur peut le reprendre.
func closeLostPortal(tx *sql.Tx, old host.Host, kind host.Kind, domains []string) error {
	kept := func(name string) bool { return kind == host.KindPortal && slices.Contains(domains, name) }
	if old.Kind != host.KindPortal || !slices.ContainsFunc(old.Domains, func(name string) bool { return !kept(name) }) {
		return nil
	}
	return store.CloseAllMemberSessions(tx)
}

// deleteHost supprime un hôte.
func (rt *router) deleteHost(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	// La version vue par l'utilisateur ; absente ou fausse : périmée.
	version, _ := strconv.Atoi(r.URL.Query().Get("version"))
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "host.delete", func(tx *sql.Tx) (auditInfo, error) {
		h, err := store.HostIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		if err := store.DeleteHost(tx, id, version); err != nil {
			return auditInfo{}, err
		}
		if err := closeLostPortal(tx, h, "", nil); err != nil {
			return auditInfo{}, err
		}
		state, err := store.SnapshotIn(r.Context(), tx)
		if err == nil && host.PortalMissing(state.Hosts) {
			err = errPortalInUse
		}
		return hostInfo(h, ""), err
	})
	if err != nil {
		hostError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// audit renvoie les derniers changements (limit, 100 par défaut, 1000 au plus).
func (rt *router) audit(w http.ResponseWriter, r *http.Request, _ store.Session) {
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit < 1 {
		limit = 100
	}
	entries, err := rt.service.store.ListAudit(r.Context(), min(limit, 1000))
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

// status dit si Caddy tourne et quel chargement a échoué.
func (rt *router) status(w http.ResponseWriter, _ *http.Request, _ store.Session) {
	writeJSON(w, http.StatusOK, map[string]any{"caddy": rt.service.engine.Running(), "lastError": rt.service.LastError()})
}
