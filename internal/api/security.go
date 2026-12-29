package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"gatewarden/internal/crowdsec"
	"gatewarden/internal/geoip"
	"gatewarden/internal/host"
	"gatewarden/internal/logs"
	"gatewarden/internal/store"
	"gatewarden/internal/waf"
)

// WAFEvents donne les requêtes signalées par le pare-feu (voir waf.Collector).
type WAFEvents interface {
	Recent() []waf.Event
	Counts(now time.Time) (blocked, observed int)
}

// CrowdSec interroge CrowdSec (voir crowdsec.Client).
type CrowdSec interface {
	State(ctx context.Context) crowdsec.State
	Bans(ctx context.Context, now time.Time) ([]crowdsec.Ban, error)
}

// Blocklist dit ce que Caddy sait des bannissements (voir engine.Engine).
type Blocklist interface {
	CrowdSecInfo(ctx context.Context) (active int, populated bool, err error)
}

// securityRoutes déclare la page Sécurité.
func (rt *router) securityRoutes() {
	rt.mux.HandleFunc("GET /api/security/events", rt.requireUser(rt.securityEvents))
	rt.mux.HandleFunc("GET /api/security/status", rt.requireUser(rt.securityStatus))
	rt.mux.HandleFunc("GET /api/security/bans", rt.requireUser(rt.securityBans))
	rt.mux.HandleFunc("POST /api/hosts/{id}/waf-exclusions", rt.requireUser(rt.excludeRule))
	rt.allowedRoutes()
}

// ruleView est une règle, avec ce qu'on peut en faire pour ce site.
type ruleView struct {
	waf.Rule
	Excludable bool `json:"excludable"`
	Excluded   bool `json:"excluded"` // déjà écartée depuis
}

// eventView est un événement rattaché à son hôte ; hostId vaut 0 s'il n'existe plus.
type eventView struct {
	waf.Event
	Country     string     `json:"country"` // de l'adresse ; vide : inconnu
	HostID      int64      `json:"hostId"`
	HostVersion int        `json:"hostVersion"`
	Rules       []ruleView `json:"rules"`
}

// serving renvoie l'hôte qui sert name : un nom exact l'emporte sur un joker.
func serving(hosts []host.Host, name string) (found host.Host) {
	for _, h := range hosts {
		for _, d := range h.Domains {
			if d == name {
				return h
			}
			if strings.HasPrefix(d, "*.") && host.Covers(d, name) {
				found = h
			}
		}
	}
	return found
}

// securityEvents renvoie les dernières requêtes signalées, la plus récente d'abord.
func (rt *router) securityEvents(w http.ResponseWriter, r *http.Request, _ store.Session) {
	hosts, err := rt.service.store.ListHosts(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	out := []eventView{}
	if rt.config.WAFEvents != nil {
		// Ces requêtes ne sont qu'en mémoire, mais le réglage vaut partout où l'on lit.
		masked := rt.config.RequestLog != nil && rt.config.RequestLog.MaskIP()
		for _, e := range rt.config.WAFEvents.Recent() {
			if masked {
				e.IP = logs.MaskIP(e.IP)
			}
			h := serving(hosts, e.Host)
			view := eventView{Event: e, Country: geoip.Country(e.IP), HostID: h.ID, HostVersion: h.Version, Rules: []ruleView{}}
			for _, rule := range e.Rules {
				view.Rules = append(view.Rules, ruleView{rule, host.CanExclude(rule.ID), slices.Contains(h.WAFExclusions, rule.ID)})
			}
			out = append(out, view)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// minFreeDisk est la place en dessous de laquelle prévenir : le WAF écrit les
// fichiers envoyés sur le disque avant de les relayer.
const minFreeDisk = 1 << 30

// securityStatus résume les protections actives. À part de /api/status : CrowdSec
// peut mettre trois secondes à ne pas répondre.
func (rt *router) securityStatus(w http.ResponseWriter, r *http.Request, _ store.Session) {
	hosts, err := rt.service.store.ListHosts(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	blocking, observing, protected := 0, 0, 0
	for _, h := range hosts {
		if !h.Enabled {
			continue
		}
		switch h.WAF {
		case host.WAFBlock:
			blocking++
		case host.WAFObserve:
			observing++
		}
		if h.CrowdSec {
			protected++
		}
	}
	blocked, observed := 0, 0
	if rt.config.WAFEvents != nil {
		blocked, observed = rt.config.WAFEvents.Counts(rt.config.Now())
	}
	diskLow := false
	if blocking+observing > 0 && rt.config.FreeDisk != nil {
		free, err := rt.config.FreeDisk()
		diskLow = err == nil && free < minFreeDisk
	}
	state, active, populated, shared := crowdsec.Disabled, 0, false, ""
	if rt.config.CrowdSec != nil {
		state = rt.config.CrowdSec.State(r.Context())
	}
	if state != crowdsec.Disabled {
		if rt.config.Blocklist != nil {
			// En cas d'échec, Caddy est arrêté : le tableau de bord le dit déjà.
			active, populated, _ = rt.config.Blocklist.CrowdSecInfo(r.Context())
		}
		if protected > 0 && rt.config.SharedAddress != nil {
			shared = rt.config.SharedAddress()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"waf":      map[string]any{"protected": blocking, "observing": observing, "blocked": blocked, "observed": observed, "diskLow": diskLow},
		"crowdsec": map[string]any{"state": state, "protected": protected, "active": active, "populated": populated, "sharedAddress": shared},
	})
}

// banView est un bannissement, le pays de son adresse, ou du début de son réseau, et s'il
// est sans effet parce que l'administrateur a autorisé cette adresse.
type banView struct {
	crowdsec.Ban
	Country string `json:"country"`
	Allowed bool   `json:"allowed"`
}

// securityBans renvoie les bannissements décidés par cette installation.
func (rt *router) securityBans(w http.ResponseWriter, r *http.Request, _ store.Session) {
	if rt.config.CrowdSec == nil {
		writeJSON(w, http.StatusOK, []crowdsec.Ban{})
		return
	}
	bans, err := rt.config.CrowdSec.Bans(r.Context(), rt.config.Now())
	if err != nil {
		fail(w, http.StatusBadGateway, "crowdsec_unavailable")
		return
	}
	allowed, err := rt.service.store.Allowed(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	out := []banView{}
	for _, b := range bans {
		free := slices.ContainsFunc(allowed, func(a host.AllowedAddress) bool { return a.Covers(b.Address) })
		out = append(out, banView{b, geoip.Country(b.Address), free})
	}
	writeJSON(w, http.StatusOK, out)
}

// errUnchanged interrompt un changement qui n'en est pas un.
var errUnchanged = errors.New("rien à changer")

// excludeRule cesse d'appliquer une règle du pare-feu à un hôte, et renvoie
// l'hôte. Une règle déjà écartée n'est pas une erreur.
func (rt *router) excludeRule(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct{ Rule, Version int }
	if !readJSON(w, r, &in) {
		return
	}
	if !host.CanExclude(in.Rule) {
		fail(w, http.StatusUnprocessableEntity, "invalid_rule")
		return
	}
	var h host.Host
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "host.waf_exclusion", func(tx *sql.Tx) (auditInfo, error) {
		old, err := store.HostIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		h = old
		if slices.Contains(old.WAFExclusions, in.Rule) {
			return auditInfo{}, errUnchanged
		}
		h.Version = in.Version
		h.WAFExclusions = append(slices.Clone(old.WAFExclusions), in.Rule)
		h.Normalize()
		if errs := h.Validate(); len(errs) > 0 {
			return auditInfo{}, errInvalid(errs)
		}
		return hostInfo(h, host.Diff(old, h)), store.UpdateHost(tx, &h)
	})
	if err != nil && !errors.Is(err, errUnchanged) {
		hostError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h)
}
