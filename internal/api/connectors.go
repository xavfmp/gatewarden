package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gatewarden/internal/connector"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
	"gatewarden/internal/tunnel"
	"gatewarden/internal/version"
)

// connectorRoutes déclare les connecteurs, qui mènent aux services distants.
func (rt *router) connectorRoutes() {
	rt.mux.HandleFunc("GET /api/connectors", rt.requireUser(rt.listConnectors))
	rt.mux.HandleFunc("POST /api/connectors", rt.requireUser(rt.createConnector))
	rt.mux.HandleFunc("PUT /api/connectors/settings", rt.requireUser(rt.saveConnectorSettings))
	rt.mux.HandleFunc("PUT /api/connectors/{id}", rt.requireUser(rt.updateConnector))
	rt.mux.HandleFunc("DELETE /api/connectors/{id}", rt.requireUser(rt.deleteConnector))
	rt.mux.HandleFunc("POST /api/connectors/{id}/renew", rt.requireUser(rt.renewConnector))
	rt.mux.HandleFunc("POST /api/connectors/{id}/test", rt.requireUser(rt.testConnector))
}

// connectorView est un connecteur, son état et ce qui en dépend.
type connectorView struct {
	connector.Connector
	Status   tunnel.Status `json:"status"`
	Outdated bool          `json:"outdated"` // d'une autre version que Gatewarden
	Users    []string      `json:"users"`    // sites et streams
}

// connectorPort est le port ouvert aux connecteurs, 0 s'il n'y en a pas.
func (rt *router) connectorPort() int {
	if rt.service.Tunnels == nil {
		return 0
	}
	return rt.service.Tunnels.Port()
}

// listConnectors renvoie les connecteurs, le port ouvert (null si aucun), l'adresse
// publique annoncée et l'image à lancer.
func (rt *router) listConnectors(w http.ResponseWriter, r *http.Request, _ store.Session) {
	state, err := rt.service.store.Snapshot(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	var port *int
	status, failure := map[int64]tunnel.Status{}, ""
	if n := rt.connectorPort(); n != 0 {
		port, status = &n, rt.service.Tunnels.Status()
		if rt.service.Tunnels.Err() != nil {
			failure = "connector_port"
		}
	}
	views := []connectorView{}
	for _, c := range state.Connectors {
		v := connectorView{Connector: c, Status: status[c.ID], Users: []string{}}
		v.Outdated = v.Status.Version != "" && version.Minor(v.Status.Version) != version.Minor(version.Version)
		for _, h := range state.Hosts {
			if h.ConnectorID != nil && *h.ConnectorID == c.ID {
				v.Users = append(v.Users, h.Domains[0])
			}
		}
		for _, x := range state.Streams {
			if x.ConnectorID != nil && *x.ConnectorID == c.ID {
				v.Users = append(v.Users, x.Name)
			}
		}
		views = append(views, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"port": port, "error": failure, "image": rt.config.ConnectorImage, "settings": state.ConnectorSettings, "connectors": views})
}

// connectorInput est la saisie d'un connecteur.
type connectorInput struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Version int    `json:"version"`
	Lang    string `json:"lang"` // langue des commentaires du fichier à lancer
}

// readConnector lit et vérifie la saisie.
func readConnector(w http.ResponseWriter, r *http.Request) (in connectorInput, c connector.Connector, ok bool) {
	if !readJSON(w, r, &in) {
		return in, c, false
	}
	c = connector.Connector{Name: in.Name, Enabled: in.Enabled, Version: in.Version}
	c.Normalize()
	if errs := c.Validate(); errs != nil {
		hostError(w, errInvalid(errs))
		return in, c, false
	}
	return in, c, true
}

// issued est la réponse à une création ou à un renouvellement : c'est la seule fois où
// le jeton est montré.
type issued struct {
	Connector connector.Connector `json:"connector"`
	Token     string              `json:"token"`
	Compose   string              `json:"compose"`
}

// issue renvoie de quoi lancer c, dont la clé privée est private.
func (rt *router) issue(c connector.Connector, private connector.Key, s connector.Settings, lang string) issued {
	t := connector.Token{Endpoint: s.Endpoint, Server: s.Private.Public(), Private: private, Shared: c.Shared, Address: c.Address}
	return issued{Connector: c, Token: t.Encode(), Compose: connector.Compose(c, t, rt.config.ConnectorImage, lang)}
}

// settingsWithEndpoint renvoie le bout de Gatewarden, ou une erreur de saisie si son
// adresse publique n'est pas réglée : un jeton sans adresse ne servirait à rien.
func settingsWithEndpoint(ctx context.Context, tx *sql.Tx) (connector.Settings, error) {
	s, err := store.ConnectorSettingsIn(ctx, tx)
	if err == nil && s.Endpoint == "" {
		err = errInvalid{{Field: "endpoint", Code: "required"}}
	}
	return s, err
}

// createConnector ajoute un connecteur et renvoie ce qu'il faut lancer là-bas.
func (rt *router) createConnector(w http.ResponseWriter, r *http.Request, s store.Session) {
	if rt.connectorPort() == 0 {
		fail(w, http.StatusConflict, "connectors_disabled")
		return
	}
	in, c, ok := readConnector(w, r)
	if !ok {
		return
	}
	private := connector.NewPrivateKey()
	c.Public, c.Shared, c.Enabled = private.Public(), connector.NewSharedKey(), true
	var settings connector.Settings
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "connector.create", func(tx *sql.Tx) (auditInfo, error) {
		if err := store.CreateConnector(r.Context(), tx, &c); err != nil {
			return auditInfo{}, err
		}
		var err error
		settings, err = settingsWithEndpoint(r.Context(), tx) // la clé de Gatewarden vient peut-être de naître
		return auditInfo{Object: c.Name}, err
	})
	if err != nil {
		connectorError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rt.issue(c, private, settings, in.Lang))
}

// updateConnector renomme, active ou désactive un connecteur.
func (rt *router) updateConnector(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	_, c, ok := readConnector(w, r)
	if !ok {
		return
	}
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "connector.update", func(tx *sql.Tx) (auditInfo, error) {
		old, err := store.ConnectorIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		c.ID, c.Address, c.Public, c.Shared = old.ID, old.Address, old.Public, old.Shared
		var changes []string
		if old.Name != c.Name {
			changes = append(changes, fmt.Sprintf("name: %s → %s", old.Name, c.Name))
		}
		if old.Enabled != c.Enabled {
			changes = append(changes, fmt.Sprintf("enabled: %t → %t", old.Enabled, c.Enabled))
		}
		return auditInfo{Object: c.Name, Detail: strings.Join(changes, "; ")}, store.UpdateConnector(tx, &c)
	})
	if err != nil {
		connectorError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// renewConnector donne un nouveau jeton à un connecteur : l'ancien ne marche plus.
func (rt *router) renewConnector(w http.ResponseWriter, r *http.Request, s store.Session) {
	if rt.connectorPort() == 0 {
		fail(w, http.StatusConflict, "connectors_disabled")
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in connectorInput
	if !readJSON(w, r, &in) {
		return
	}
	private := connector.NewPrivateKey()
	var c connector.Connector
	var settings connector.Settings
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "connector.renew", func(tx *sql.Tx) (auditInfo, error) {
		var err error
		if settings, err = settingsWithEndpoint(r.Context(), tx); err != nil {
			return auditInfo{}, err
		}
		if c, err = store.ConnectorIn(r.Context(), tx, id); err != nil {
			return auditInfo{}, err
		}
		c.Version, c.Public, c.Shared = in.Version, private.Public(), connector.NewSharedKey()
		return auditInfo{Object: c.Name}, store.UpdateConnector(tx, &c)
	})
	if err != nil {
		connectorError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rt.issue(c, private, settings, in.Lang))
}

// deleteConnector supprime un connecteur que rien n'emploie.
func (rt *router) deleteConnector(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("version")) // absente : périmée
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "connector.delete", func(tx *sql.Tx) (auditInfo, error) {
		c, err := store.ConnectorIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		return auditInfo{Object: c.Name}, store.DeleteConnector(r.Context(), tx, id, n)
	})
	if err != nil {
		connectorError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// saveConnectorSettings règle l'adresse publique mise dans les prochains jetons. Ceux
// déjà donnés gardent la leur.
func (rt *router) saveConnectorSettings(w http.ResponseWriter, r *http.Request, s store.Session) {
	port := rt.connectorPort()
	if port == 0 {
		fail(w, http.StatusConflict, "connectors_disabled")
		return
	}
	var in connector.Settings
	if !readJSON(w, r, &in) {
		return
	}
	endpoint, ok := connector.NormalizeEndpoint(in.Endpoint, port)
	if !ok {
		hostError(w, errInvalid{{Field: "endpoint", Code: "invalid_endpoint"}})
		return
	}
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "connector.settings", func(tx *sql.Tx) (auditInfo, error) {
		return auditInfo{Object: endpoint}, store.SaveConnectorEndpoint(tx, endpoint, in.Version)
	})
	if err != nil {
		connectorError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, connector.Settings{Endpoint: endpoint, Version: in.Version + 1})
}

// testConnector essaie de joindre une cible depuis un connecteur. La réponse est un
// code, vide si la cible a répondu : un échec n'est pas une erreur de l'API.
func (rt *router) testConnector(w http.ResponseWriter, r *http.Request, _ store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		Protocol   string `json:"protocol"` // tcp ou udp
		TargetHost string `json:"targetHost"`
		TargetPort int    `json:"targetPort"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.TargetHost = strings.TrimSpace(in.TargetHost)
	var errs errInvalid
	if in.Protocol != "tcp" && in.Protocol != "udp" {
		errs = append(errs, host.FieldError{Field: "protocol", Code: "invalid"})
	}
	if !host.ValidTarget(in.TargetHost) {
		errs = append(errs, host.FieldError{Field: "targetHost", Code: "invalid_target"})
	}
	if in.TargetPort < 1 || in.TargetPort > 65535 {
		errs = append(errs, host.FieldError{Field: "targetPort", Code: "invalid_port"})
	}
	if errs != nil {
		hostError(w, errs)
		return
	}
	code := tunnel.CodeOffline
	if rt.service.Tunnels != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		c, err := rt.service.Tunnels.Dial(ctx, connector.Route{ConnectorID: id, Network: in.Protocol, Target: net.JoinHostPort(in.TargetHost, strconv.Itoa(in.TargetPort))})
		var target *tunnel.TargetError
		if err == nil {
			c.Close()
			code = ""
		} else if errors.As(err, &target) {
			code = target.Code
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"code": code})
}

// connectorError traduit une erreur de changement d'un connecteur.
func connectorError(w http.ResponseWriter, err error) {
	var used *store.ConnectorInUse
	switch {
	case errors.As(err, &used):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "connector_in_use", "detail": strings.Join(used.Users, ", ")})
	case errors.Is(err, store.ErrNameTaken):
		fail(w, http.StatusConflict, "name_taken")
	case errors.Is(err, store.ErrTooManyConnectors):
		fail(w, http.StatusConflict, "too_many_connectors")
	default:
		hostError(w, err)
	}
}
