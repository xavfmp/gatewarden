package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"gatewarden/internal/alert"
	"gatewarden/internal/store"
)

// Alerts dit comment se passent les envois (voir alert.Service).
type Alerts interface {
	Status() map[string]alert.ChannelStatus
}

// historySize est le nombre d'alertes passées que montre l'interface.
const historySize = 100

// alertRoutes déclare les alertes et leurs réglages.
func (rt *router) alertRoutes() {
	rt.mux.HandleFunc("GET /api/alerts", rt.requireUser(rt.listAlerts))
	rt.mux.HandleFunc("GET /api/alerts/settings", rt.requireUser(rt.getAlertSettings))
	rt.mux.HandleFunc("PUT /api/alerts/settings", rt.requireUser(rt.saveAlertSettings))
	rt.mux.HandleFunc("POST /api/alerts/test", rt.requireUser(rt.testAlert))
	// Les secrets enregistrés sont masqués des journaux dès le démarrage.
	if a, err := rt.service.store.AlertSettings(context.Background()); err == nil {
		rt.hideAlertSecrets(a.Secrets)
	}
}

// hideAlertSecrets masque x des journaux et des messages.
func (rt *router) hideAlertSecrets(x store.AlertSecrets) {
	rt.service.Secrets.Add(x.Password, x.Token, x.WebhookURL, strings.TrimPrefix(x.Authorization, "Bearer "), x.HeartbeatURL)
}

// alertView est une alerte telle que l'interface la montre ; les heures sont en secondes
// Unix, 0 si elles n'ont pas lieu d'être.
type alertView struct {
	ID int64 `json:"id"`
	store.Problem
	Unstable bool  `json:"unstable"`
	Since    int64 `json:"since"`
	Told     int64 `json:"told"`
	Ended    int64 `json:"ended"`
}

// alertViews traduit list.
func alertViews(list []store.Alert) []alertView {
	out := []alertView{}
	for _, a := range list {
		v := alertView{ID: a.ID, Problem: a.Problem, Unstable: a.Unstable, Since: a.Since.Unix()}
		if !a.Told.IsZero() {
			v.Told = a.Told.Unix()
		}
		if !a.Ended.IsZero() {
			v.Ended = a.Ended.Unix()
		}
		out = append(out, v)
	}
	return out
}

// listAlerts renvoie les alertes en cours, les dernières closes, et le nombre de canaux
// qui préviennent quelqu'un.
func (rt *router) listAlerts(w http.ResponseWriter, r *http.Request, _ store.Session) {
	open, err := rt.service.store.OpenAlerts(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	history, err := rt.service.store.AlertHistory(r.Context(), historySize)
	if err != nil {
		internalError(w, err)
		return
	}
	a, err := rt.service.store.AlertSettings(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	channels := 0
	for _, on := range []bool{a.Email.Enabled, a.Ntfy.Enabled, a.Webhook.Enabled} {
		if on {
			channels++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"open": alertViews(open), "history": alertViews(history), "channels": channels})
}

// alertSettingsView est ce que l'API montre des réglages : aucun secret n'en ressort, on
// sait seulement s'il existe, et vers quel serveur il va.
type alertSettingsView struct {
	store.AlertSettings
	HasPassword      bool                           `json:"hasPassword"`
	HasToken         bool                           `json:"hasToken"`
	HasAuthorization bool                           `json:"hasAuthorization"`
	WebhookOrigin    string                         `json:"webhookOrigin"`
	HeartbeatOrigin  string                         `json:"heartbeatOrigin"`
	Status           map[string]alert.ChannelStatus `json:"status"`
}

// origin renvoie le protocole et le serveur de address, écrits comme le fait un navigateur
// (minuscules, sans le port habituel) : l'interface les compare. "" si elle est illisible.
func origin(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return ""
	}
	server, scheme := strings.ToLower(u.Host), strings.ToLower(u.Scheme)
	return scheme + "://" + strings.TrimSuffix(server, map[string]string{"http": ":80", "https": ":443"}[scheme])
}

// alertSettingsView masque a.
func (rt *router) alertSettingsView(a store.AlertSettings) alertSettingsView {
	v := alertSettingsView{AlertSettings: a, HasPassword: a.Secrets.Password != "", HasToken: a.Secrets.Token != "",
		HasAuthorization: a.Secrets.Authorization != "", Status: map[string]alert.ChannelStatus{}}
	v.WebhookOrigin = origin(a.Secrets.WebhookURL)
	v.HeartbeatOrigin = origin(a.Secrets.HeartbeatURL)
	if rt.config.Alerts != nil {
		v.Status = rt.config.Alerts.Status()
	}
	return v
}

// getAlertSettings renvoie les réglages.
func (rt *router) getAlertSettings(w http.ResponseWriter, r *http.Request, _ store.Session) {
	a, err := rt.service.store.AlertSettings(r.Context())
	reply(w, http.StatusOK, rt.alertSettingsView(a), err)
}

// alertInput est la saisie des réglages. Un secret absent garde celui qui est enregistré,
// si le serveur est le même ; vide, il est retiré.
type alertInput struct {
	store.AlertSettings
	Password      *string `json:"password"`
	Token         *string `json:"token"`
	WebhookURL    *string `json:"webhookUrl"`
	Authorization *string `json:"authorization"`
	HeartbeatURL  *string `json:"heartbeatUrl"`
	Channel       string  `json:"channel"` // canal à essayer
}

// kept renvoie le secret saisi, sinon l'ancien si same est vrai.
func kept(typed *string, old string, same bool) string {
	if typed != nil {
		return strings.TrimSpace(*typed)
	}
	if same {
		return old
	}
	return ""
}

// settings complète la saisie avec les secrets de previous, sans jamais envoyer ceux
// d'un serveur à un autre.
func (in alertInput) settings(previous store.AlertSettings) store.AlertSettings {
	a, old := in.AlertSettings, previous.Secrets
	for _, s := range []*string{&a.Email.Host, &a.Email.Username, &a.Email.From, &a.Ntfy.Server, &a.Ntfy.Topic} {
		*s = strings.TrimSpace(*s)
	}
	to := []string{}
	for _, s := range a.Email.To {
		if s = strings.TrimSpace(s); s != "" && !slices.Contains(to, s) {
			to = append(to, s)
		}
	}
	a.Email.To = to
	a.Ntfy.Server = strings.TrimSuffix(a.Ntfy.Server, "/")

	e, was := a.Email, previous.Email
	a.Secrets = store.AlertSecrets{
		Password: kept(in.Password, old.Password, e.Host == was.Host && e.Port == was.Port && e.Security == was.Security && e.Username == was.Username),
		Token:    kept(in.Token, old.Token, a.Ntfy.Server == previous.Ntfy.Server),
		// L'adresse n'est pas montrée : absente, elle n'a pas changé.
		WebhookURL:   kept(in.WebhookURL, old.WebhookURL, true),
		HeartbeatURL: kept(in.HeartbeatURL, old.HeartbeatURL, true),
	}
	if e.Username == "" {
		a.Secrets.Password = ""
	}
	a.Secrets.Authorization = kept(in.Authorization, old.Authorization, origin(a.Secrets.WebhookURL) == origin(old.WebhookURL))
	return a
}

// alertDetail résume les réglages pour le journal des changements, sans adresse.
func alertDetail(a store.AlertSettings) string {
	return fmt.Sprintf("email: %t; ntfy: %t; webhook: %t; heartbeat: %t; off: %s; ignoredHosts: %d; wafThreshold: %d",
		a.Email.Enabled, a.Ntfy.Enabled, a.Webhook.Enabled, a.Heartbeat.Enabled,
		strings.Join(a.Off, ", "), len(a.IgnoredHosts), a.WAFThreshold)
}

// saveAlertSettings remplace les réglages. Ils valent dès le tour suivant.
func (rt *router) saveAlertSettings(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in alertInput
	if !readJSON(w, r, &in) {
		return
	}
	var a store.AlertSettings
	err := rt.memberChange(r, s, "alerts.settings", func(tx *sql.Tx) (auditInfo, error) {
		previous, err := store.AlertSettingsIn(r.Context(), tx)
		if err != nil {
			return auditInfo{}, err
		}
		if a = in.settings(previous); a.Version != previous.Version {
			return auditInfo{}, store.ErrStale // avant de juger une saisie dépassée
		}
		if errs := alert.Check(a); len(errs) > 0 {
			return auditInfo{}, errInvalid(errs)
		}
		state, err := store.SnapshotIn(r.Context(), tx)
		if err != nil {
			return auditInfo{}, err
		}
		wanted := a.IgnoredHosts
		a.IgnoredHosts = []int64{}
		for _, h := range state.Hosts {
			if slices.Contains(wanted, h.ID) {
				a.IgnoredHosts = append(a.IgnoredHosts, h.ID)
			}
		}
		rt.hideAlertSecrets(a.Secrets)
		return auditInfo{Detail: alertDetail(a)}, store.SaveAlertSettings(tx, &a)
	})
	reply(w, http.StatusOK, rt.alertSettingsView(a), err)
}

// testAlert envoie un essai par un canal avec les réglages saisis, sans rien enregistrer.
func (rt *router) testAlert(w http.ResponseWriter, r *http.Request, _ store.Session) {
	var in alertInput
	if !readJSON(w, r, &in) {
		return
	}
	previous, err := rt.service.store.AlertSettings(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	a := in.settings(previous)
	// Lui seul est vérifié : les autres sont peut-être à moitié remplis.
	a.Email.Enabled, a.Ntfy.Enabled = in.Channel == alert.EmailChannel, in.Channel == alert.NtfyChannel
	a.Webhook.Enabled, a.Heartbeat.Enabled = in.Channel == alert.WebhookChannel, in.Channel == alert.HeartbeatChannel
	if !(a.Email.Enabled || a.Ntfy.Enabled || a.Webhook.Enabled || a.Heartbeat.Enabled) {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	rt.hideAlertSecrets(a.Secrets)
	if errs := alert.Check(a); len(errs) > 0 {
		hostError(w, errInvalid(errs))
		return
	}
	err = alert.Test(r.Context(), a, in.Channel)
	var failure *alert.SendError
	if errors.As(err, &failure) {
		detail := ""
		if failure.Status != 0 {
			detail = strconv.Itoa(failure.Status)
		}
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": failure.Code, "detail": detail})
		return
	}
	reply(w, http.StatusOK, done, err)
}
