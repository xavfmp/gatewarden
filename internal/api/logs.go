package api

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // fuseaux horaires, quelle que soit l'image

	"gatewarden/internal/geoip"
	"gatewarden/internal/logs"
	"gatewarden/internal/store"
)

// logRoutes déclare les requêtes reçues par les sites, leurs statistiques et leurs
// réglages.
func (rt *router) logRoutes() {
	rt.mux.HandleFunc("GET /api/requests", rt.requireUser(rt.withLog(rt.searchRequests)))
	rt.mux.HandleFunc("GET /api/requests/{id}", rt.requireUser(rt.withLog(rt.getRequest)))
	rt.mux.HandleFunc("GET /api/stats", rt.requireUser(rt.withLog(rt.stats)))
	rt.mux.HandleFunc("GET /api/stats/top", rt.requireUser(rt.withLog(rt.statsTop)))
	rt.mux.HandleFunc("GET /api/countries", rt.requireUser(rt.countries))
	rt.mux.HandleFunc("GET /api/logs/settings", rt.requireUser(rt.logSettings))
	rt.mux.HandleFunc("PUT /api/logs/settings", rt.requireUser(rt.withLog(rt.saveLogSettings)))
	rt.mux.HandleFunc("DELETE /api/logs", rt.requireUser(rt.withLog(rt.clearLogs)))
}

// withLog répond 503, avec la raison, si la base des requêtes n'est pas ouverte.
func (rt *router) withLog(next func(http.ResponseWriter, *http.Request, store.Session)) func(http.ResponseWriter, *http.Request, store.Session) {
	return func(w http.ResponseWriter, r *http.Request, s store.Session) {
		if rt.config.RequestLog == nil {
			fail(w, http.StatusServiceUnavailable, cmp.Or(rt.config.RequestLogError, "logs_unavailable"))
			return
		}
		next(w, r, s)
	}
}

// logError traduit un échec de lecture des requêtes.
func logError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, context.Canceled): // le visiteur est parti
	case errors.Is(err, logs.ErrBusy), errors.Is(err, context.DeadlineExceeded):
		fail(w, http.StatusServiceUnavailable, "search_busy")
	case errors.Is(err, logs.ErrPeriod):
		fail(w, http.StatusUnprocessableEntity, "invalid_period")
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "request_gone")
	default:
		internalError(w, err)
	}
}

// siteOf renvoie le site demandé : absent, tous ; vide, les noms inconnus.
func siteOf(q url.Values) *string {
	if !q.Has("site") {
		return nil
	}
	site := q.Get("site")
	return &site
}

// countryRE reconnaît un code de pays.
var countryRE = regexp.MustCompile(`^[A-Z]{2}$`)

// readCountry met un code de pays en majuscules ; logs.NoCountry reste tel quel.
func readCountry(s string) string {
	if s == logs.NoCountry {
		return s
	}
	return strings.ToUpper(s)
}

// countries renvoie les codes des pays que l'on peut chercher.
func (rt *router) countries(w http.ResponseWriter, _ *http.Request, _ store.Session) {
	writeJSON(w, http.StatusOK, geoip.Codes())
}

// readFilter traduit les paramètres de la recherche ; code dit ce qui ne va pas.
func readFilter(q url.Values) (f logs.Filter, code string) {
	f = logs.Filter{Site: siteOf(q), Member: q.Get("member"), Method: strings.ToUpper(q.Get("method")), Refused: q.Get("refused"),
		Country: readCountry(q.Get("country")),
		Text:    q.Get("text"), Live: q.Has("after")}
	if len(f.Text) > 200 {
		return f, "invalid_text"
	}
	if f.Country != "" && f.Country != logs.NoCountry && !countryRE.MatchString(f.Country) {
		return f, "bad_request"
	}
	if ip := strings.TrimSpace(q.Get("ip")); ip != "" {
		if a, err := netip.ParseAddr(ip); err == nil {
			a = a.Unmap().WithZone("")
			f.IP = netip.PrefixFrom(a, a.BitLen())
		} else if p, err := netip.ParsePrefix(ip); err == nil {
			f.IP = p.Masked()
		} else {
			return f, "invalid_ip"
		}
	}
	if s := q.Get("status"); s != "" {
		if class, ok := strings.CutSuffix(strings.ToLower(s), "xx"); ok && len(class) == 1 && class[0] >= '1' && class[0] <= '5' {
			f.Class = int(class[0] - '0')
		} else if n, err := strconv.Atoi(s); err == nil && n >= 100 && n <= 599 {
			f.Status = n
		} else {
			return f, "invalid_status"
		}
	}
	switch f.Refused {
	case "", "any", "crowdsec", "access", "waf":
	default:
		return f, "bad_request"
	}
	for _, x := range []struct {
		name string
		into *int64
	}{{"from", &f.From}, {"to", &f.To}, {"before", &f.Before}, {"after", &f.After}, {"slower", &f.Slower}} {
		if s := q.Get(x.name); s != "" {
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil || n < 0 {
				return f, "bad_request"
			}
			*x.into = n
		}
	}
	if f.To != 0 && f.From >= f.To {
		return f, "invalid_period"
	}
	return f, ""
}

// searchRequests renvoie une page de requêtes, la plus récente d'abord.
func (rt *router) searchRequests(w http.ResponseWriter, r *http.Request, _ store.Session) {
	f, code := readFilter(r.URL.Query())
	if code != "" {
		fail(w, http.StatusUnprocessableEntity, code)
		return
	}
	f.Masked = rt.config.RequestLog.MaskIP()
	page, err := rt.config.RequestLog.Search(r.Context(), f)
	if err != nil {
		logError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// getRequest renvoie le détail d'une requête.
func (rt *router) getRequest(w http.ResponseWriter, r *http.Request, _ store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	detail, err := rt.config.RequestLog.Get(r.Context(), id)
	if err != nil {
		logError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

// zoneOf renvoie le fuseau demandé, UTC par défaut ; répond 422 s'il est inconnu.
func zoneOf(w http.ResponseWriter, r *http.Request) (*time.Location, bool) {
	name := r.URL.Query().Get("tz")
	loc, err := time.LoadLocation(name)
	if err != nil || name == "Local" { // celui du serveur ne dit rien au visiteur
		fail(w, http.StatusUnprocessableEntity, "bad_request")
		return nil, false
	}
	return loc, true
}

// stats renvoie les graphiques d'une période.
func (rt *router) stats(w http.ResponseWriter, r *http.Request, _ store.Session) {
	loc, ok := zoneOf(w, r)
	if !ok {
		return
	}
	stats, err := rt.config.RequestLog.Stats(r.Context(), r.URL.Query().Get("period"), siteOf(r.URL.Query()), loc)
	if err != nil {
		logError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

// statsTop renvoie les classements d'une période : à part, car plus longs à calculer.
func (rt *router) statsTop(w http.ResponseWriter, r *http.Request, _ store.Session) {
	loc, ok := zoneOf(w, r)
	if !ok {
		return
	}
	top, err := rt.config.RequestLog.Top(r.Context(), r.URL.Query().Get("period"), siteOf(r.URL.Query()), loc)
	if err != nil {
		logError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, top)
}

// logSettingsView joint aux réglages l'état du journal.
type logSettingsView struct {
	store.LogSettings
	Status logs.Status `json:"status"`
	// Error dit pourquoi rien n'est journalisé, par un code d'erreur.
	Error string `json:"unavailable"`
	// KeepsAddresses prévient que les adresses déjà enregistrées restent entières.
	KeepsAddresses bool `json:"keepsAddresses"`
}

// logSettings renvoie les réglages et l'état du journal.
func (rt *router) logSettings(w http.ResponseWriter, r *http.Request, _ store.Session) {
	settings, err := rt.service.store.LogSettings(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	view := logSettingsView{LogSettings: settings}
	if rt.config.RequestLog == nil {
		view.Error = cmp.Or(rt.config.RequestLogError, "logs_unavailable")
	} else if view.Status, err = rt.config.RequestLog.Status(r.Context()); err != nil {
		// La base a un souci : l'écran des réglages doit s'ouvrir quand même.
		view.Status.Failing = true
	}
	writeJSON(w, http.StatusOK, view)
}

// saveLogSettings enregistre et applique les réglages. Les requêtes déjà gardées ne
// sont pas réécrites : la réponse le dit quand cela compte.
func (rt *router) saveLogSettings(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in store.LogSettings
	if !readJSON(w, r, &in) {
		return
	}
	if errs := in.Validate(); len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation", "fields": errs})
		return
	}
	old, err := rt.service.store.LogSettings(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	err = rt.memberChange(r, s, "logs.settings", func(tx *sql.Tx) (auditInfo, error) {
		detail := fmt.Sprintf("days: %d; sizeMib: %d; maskIp: %t", in.Days, in.SizeMiB, in.MaskIP)
		return auditInfo{Detail: detail}, store.SaveLogSettings(tx, in)
	})
	if err != nil {
		hostError(w, err)
		return
	}
	in.Version++
	rt.config.RequestLog.Configure(in)
	view := logSettingsView{LogSettings: in, KeepsAddresses: in.MaskIP && !old.MaskIP}
	if view.Status, err = rt.config.RequestLog.Status(r.Context()); err != nil {
		view.Status.Failing = true
	}
	view.KeepsAddresses = view.KeepsAddresses && view.Status.Oldest != 0
	writeJSON(w, http.StatusOK, view)
}

// clearLogs efface toutes les requêtes et toutes les statistiques.
func (rt *router) clearLogs(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in struct{ Password, Code string }
	if !readJSON(w, r, &in) {
		return
	}
	if _, _, ok := rt.confirm(w, r, s, in.Password, in.Code); !ok {
		return
	}
	// Commencé, l'effacement va au bout : une base à moitié vidée tromperait.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
	defer cancel()
	if err := rt.config.RequestLog.Clear(ctx); err != nil {
		internalError(w, err)
		return
	}
	err := rt.service.store.Tx(ctx, func(tx *sql.Tx) error {
		return store.AddAudit(tx, rt.config.Now(), s.Email, "logs.clear", "", "")
	})
	if err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
