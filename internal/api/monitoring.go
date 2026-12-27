package api

import (
	"crypto/subtle"
	"database/sql"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"gatewarden/internal/alert"
	"gatewarden/internal/auth"
	"gatewarden/internal/host"
	"gatewarden/internal/logs"
	"gatewarden/internal/store"
	"gatewarden/internal/version"
)

// Supervision : deux pages en lecture seule pour des outils comme Prometheus ou Uptime
// Kuma, ouvertes par un jeton qui ne sert qu'à elles. Elles nomment les sites, les
// connecteurs et les certificats ; aucun réglage, secret, chemin ni donnée de visiteur n'y
// figure. Leur forme est stable : on y ajoute, on n'y renomme rien.

// unknownSite désigne les requêtes vers des noms inconnus. Aucun domaine ne s'écrit ainsi.
const unknownSite = "_unknown"

// monitoringRoutes déclare les deux pages et leur réglage.
func (rt *router) monitoringRoutes() {
	rt.mux.HandleFunc("GET /api/monitoring", rt.requireUser(rt.getMonitoring))
	rt.mux.HandleFunc("POST /api/monitoring", rt.requireUser(rt.openMonitoring))
	rt.mux.HandleFunc("DELETE /api/monitoring", rt.requireUser(rt.closeMonitoring))
	rt.mux.HandleFunc("GET /metrics", rt.requireMonitor(rt.metrics))
	rt.mux.HandleFunc("GET /api/v1/status", rt.requireMonitor(rt.monitorStatus))
}

// monitoringView dit si l'accès est ouvert ; les heures sont en secondes Unix, 0 pour jamais.
type monitoringView struct {
	Enabled  bool   `json:"enabled"`
	Created  int64  `json:"created"`
	LastRead int64  `json:"lastRead"`        // depuis le démarrage
	Token    string `json:"token,omitempty"` // seulement à sa création
}

// getMonitoring renvoie l'état de l'accès.
func (rt *router) getMonitoring(w http.ResponseWriter, r *http.Request, _ store.Session) {
	m, err := rt.service.store.Monitoring(r.Context())
	reply(w, http.StatusOK, monitoringView{Enabled: m.TokenHash != "", Created: unixOrZero(m.Created), LastRead: rt.scraped.Load()}, err)
}

// openMonitoring crée un jeton, montré cette seule fois, et annule le précédent.
func (rt *router) openMonitoring(w http.ResponseWriter, r *http.Request, s store.Session) {
	token, now := auth.NewToken(), rt.config.Now()
	err := rt.memberChange(r, s, "monitoring.token", func(tx *sql.Tx) (auditInfo, error) {
		return auditInfo{}, store.SetMonitoring(tx, store.Monitoring{TokenHash: auth.HashToken(token), Created: now})
	})
	if err == nil {
		rt.scraped.Store(0)
	}
	reply(w, http.StatusOK, monitoringView{Enabled: true, Created: now.Unix(), Token: token}, err)
}

// closeMonitoring ferme l'accès.
func (rt *router) closeMonitoring(w http.ResponseWriter, r *http.Request, s store.Session) {
	err := rt.memberChange(r, s, "monitoring.off", func(tx *sql.Tx) (auditInfo, error) {
		return auditInfo{}, store.SetMonitoring(tx, store.Monitoring{})
	})
	if err == nil {
		rt.scraped.Store(0)
	}
	reply(w, http.StatusOK, monitoringView{}, err)
}

// requireMonitor exige le jeton de supervision, dans l'en-tête Authorization seulement :
// une adresse finit dans des journaux. Une session de l'interface ne suffit pas. Le jeton a
// 256 bits de hasard : inutile de limiter les essais.
func (rt *router) requireMonitor(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		m, err := rt.service.store.Monitoring(r.Context())
		if err != nil {
			internalError(w, err)
			return
		}
		if m.TokenHash == "" { // rien à deviner : comme si la page n'existait pas
			fail(w, http.StatusNotFound, "not_found")
			return
		}
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare([]byte(auth.HashToken(strings.TrimSpace(token))), []byte(m.TokenHash)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="gatewarden"`)
			fail(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		rt.scraped.Store(rt.config.Now().Unix())
		next(w, r)
	}
}

// monitorProblem est un problème en cours, tel que le montre la page « Alertes ».
type monitorProblem struct {
	store.Problem
	Since int64 `json:"since"` // secondes Unix
}

// monitorStatus résume l'état : « ok », ou « problem » et la liste des alertes en cours. Le
// code HTTP reste 200 : un problème n'est pas une page injoignable.
func (rt *router) monitorStatus(w http.ResponseWriter, r *http.Request) {
	open, err := rt.service.store.OpenAlerts(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	status, problems := "ok", []monitorProblem{}
	for _, a := range open {
		status = "problem"
		problems = append(problems, monitorProblem{a.Problem, a.Since.Unix()})
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status, "version": version.Version, "problems": problems})
}

// exposition écrit des mesures au format texte de Prometheus.
type exposition struct{ strings.Builder }

// labelEscaper écrit une valeur d'étiquette, un nom de connecteur par exemple.
var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// family annonce une mesure ; toutes ses valeurs doivent suivre.
func (e *exposition) family(name, kind, help string) {
	fmt.Fprintf(e, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
}

// sample écrit une valeur ; labels alterne noms et valeurs.
func (e *exposition) sample(name string, value float64, labels ...string) {
	e.WriteString(name)
	for i := 0; i+1 < len(labels); i += 2 {
		sep := ","
		if i == 0 {
			sep = "{"
		}
		fmt.Fprintf(e, `%s%s="%s"`, sep, labels[i], labelEscaper.Replace(labels[i+1]))
	}
	if len(labels) > 0 {
		e.WriteByte('}')
	}
	e.WriteByte(' ')
	e.WriteString(strconv.FormatFloat(value, 'f', -1, 64))
	e.WriteByte('\n')
}

// metrics renvoie les mesures, au format texte de Prometheus.
func (rt *router) metrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	state, err := rt.service.store.Snapshot(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	open, err := rt.service.store.OpenAlerts(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	copies, err := rt.service.store.BackupStates(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	certificates, err := Certificates(state, rt.config.CertDir, nil, rt.config.Now())
	if err != nil {
		internalError(w, err)
		return
	}

	e := &exposition{}
	e.family("gatewarden_info", "gauge", "Running version.")
	e.sample("gatewarden_info", 1, "version", version.Version)

	e.family("gatewarden_problems", "gauge", "Open alerts, by kind.")
	counts := map[string]int{}
	for _, a := range open {
		counts[a.Kind]++
	}
	for _, kind := range alert.Kinds {
		e.sample("gatewarden_problems", float64(counts[kind]), "kind", kind)
	}

	if rt.config.RequestLog != nil {
		e.requests(state.Hosts, rt.config.RequestLog.Counters())
	}

	e.family("gatewarden_certificate_expiry_timestamp_seconds", "gauge", "End of validity of the certificate served for a domain.")
	for _, c := range certificates {
		if c.NotAfter != 0 {
			e.sample("gatewarden_certificate_expiry_timestamp_seconds", float64(c.NotAfter), "domain", c.Domain)
		}
	}

	if rt.connectorPort() != 0 {
		status := rt.service.Tunnels.Status()
		e.family("gatewarden_connector_up", "gauge", "Whether an enabled connector is connected.")
		for _, c := range state.Connectors {
			if c.Enabled {
				up := 0.0
				if status[c.ID].Connected {
					up = 1
				}
				e.sample("gatewarden_connector_up", up, "connector", c.Name)
			}
		}
	}

	if rt.config.FreeDisk != nil {
		if free, err := rt.config.FreeDisk(); err == nil {
			e.family("gatewarden_disk_free_bytes", "gauge", "Free space on the data disk.")
			e.sample("gatewarden_disk_free_bytes", float64(free))
		}
	}

	e.family("gatewarden_backup_last_success_timestamp_seconds", "gauge", "Last successful automatic backup, 0 if none yet.")
	for _, name := range slices.Sorted(maps.Keys(copies)) {
		e.sample("gatewarden_backup_last_success_timestamp_seconds", float64(unixOrZero(copies[name].OKAt)), "destination", name)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, e.String())
}

// requests écrit les compteurs de requêtes des sites activés et comptés. Un site sans
// visite y est à zéro : sans quoi sa première requête passerait inaperçue. Un site
// supprimé disparaît.
func (e *exposition) requests(hosts []host.Host, counters map[string]logs.Counters) {
	sites := []string{""}
	for _, h := range hosts {
		if h.Enabled && h.Log != host.LogOff {
			sites = append(sites, h.Domains[0])
		}
	}
	slices.Sort(sites)
	label := func(site string) string {
		if site == "" {
			return unknownSite
		}
		return site
	}
	e.family("gatewarden_requests_total", "counter", "Requests since start, by site and class of response; none: the visitor left first.")
	for _, s := range sites {
		for i, n := range counters[s].Status {
			e.sample("gatewarden_requests_total", float64(n), "site", label(s), "code", logs.StatusNames[i])
		}
	}
	e.family("gatewarden_refused_requests_total", "counter", "Requests refused by a protection since start.")
	for _, s := range sites {
		for i, n := range counters[s].Refused {
			e.sample("gatewarden_refused_requests_total", float64(n), "site", label(s), "by", logs.RefuserNames[i])
		}
	}
	e.family("gatewarden_received_bytes_total", "counter", "Bytes received from visitors since start.")
	for _, s := range sites {
		e.sample("gatewarden_received_bytes_total", float64(counters[s].Received), "site", label(s))
	}
	e.family("gatewarden_sent_bytes_total", "counter", "Bytes sent to visitors since start.")
	for _, s := range sites {
		e.sample("gatewarden_sent_bytes_total", float64(counters[s].Sent), "site", label(s))
	}
	const duration = "gatewarden_request_duration_seconds"
	e.family(duration, "histogram", "Duration of requests since start, WebSockets excluded.")
	limits := logs.DurationLimits()
	for _, s := range sites {
		var sum int64
		for i, n := range counters[s].Durations {
			sum += n
			le := "+Inf"
			if i < len(limits) {
				le = strconv.FormatFloat((time.Duration(limits[i]) * time.Millisecond).Seconds(), 'f', -1, 64)
			}
			e.sample(duration+"_bucket", float64(sum), "site", label(s), "le", le)
		}
		e.sample(duration+"_sum", float64(counters[s].Millis)/1000, "site", label(s))
		e.sample(duration+"_count", float64(sum), "site", label(s))
	}
}
