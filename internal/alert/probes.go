package alert

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"gatewarden/internal/connector"
	"gatewarden/internal/crowdsec"
	"gatewarden/internal/host"
	"gatewarden/internal/logs"
	"gatewarden/internal/store"
	"gatewarden/internal/tunnel"
)

const (
	// targetDelay borne une connexion à une cible, et maxDials leur nombre à la fois :
	// cent cibles muettes tiennent en 35 secondes.
	targetDelay = 5 * time.Second
	maxDials    = 16
	// Une panne de 5xx : assez d'erreurs pour ne pas être un hasard, et assez de
	// visiteurs touchés.
	minErrors    = 20
	errorPercent = 10
	// windowMinutes est la durée des compteurs de requêtes (voir logs.Recent).
	windowMinutes = 10
	// minFreeDisk est la place en dessous de laquelle prévenir.
	minFreeDisk = 1 << 30
	// backupMinutes est l'âge à partir duquel la dernière sauvegarde inquiète : un jour, et
	// le temps des nouveaux essais.
	backupMinutes = 30 * 60
)

// CertState est l'état du certificat d'un nom, tel que l'API le juge.
type CertState struct{ Domain, State string }

// Sources est ce que les sondes regardent. Tout est facultatif, sauf Certificates,
// ConfigError et FreeDisk.
type Sources struct {
	Connectors   func() map[int64]tunnel.Status                                 // nil : pas de connecteurs
	Dial         func(ctx context.Context, r connector.Route) (net.Conn, error) // par un connecteur
	Certificates func(store.Snapshot) ([]CertState, error)
	Requests     func() map[string]logs.Recent            // nil : requêtes non comptées
	ConfigError  func() bool                              // configuration refusée par Caddy
	CrowdSec     func(ctx context.Context) crowdsec.State // nil : non réglé
	FreeDisk     func() (uint64, error)
}

// view est ce que les sondes ont vu en un tour.
type view struct {
	off     map[string]bool // sortes ignorées par l'administrateur
	seen    []Problem
	watched map[key]bool // ce qui est surveillé, en panne ou non
	unknown map[key]bool // surveillé, mais on ne sait pas
}

// watch dit que p.Kind est surveillé pour p.Subject, et note p s'il est présent.
func (v *view) watch(p Problem, present bool) {
	if v.off[p.Kind] {
		return
	}
	v.watched[key{p.Kind, p.Subject}] = true
	if present {
		v.seen = append(v.seen, p)
	}
}

// doubt dit que kind est surveillé pour subject, sans qu'on puisse se prononcer.
func (v *view) doubt(kind, subject string) {
	v.watch(Problem{Kind: kind, Subject: subject}, false)
	v.unknown[key{kind, subject}] = true
}

// sight répond au suivi.
func (v *view) sight(kind, subject string) Sight {
	k := key{kind, subject}
	switch {
	case !v.watched[k]:
		return Unwatched
	case v.unknown[k]:
		return Unknown
	}
	return Watched
}

// look interroge toutes les sondes. L'erreur dit que rien ne peut être conclu.
func (s *Service) look(ctx context.Context, settings store.AlertSettings, now time.Time) (*view, error) {
	state, err := s.db.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	v := &view{off: map[string]bool{}, watched: map[key]bool{}, unknown: map[key]bool{}}
	for _, kind := range settings.Off {
		v.off[kind] = true
	}
	ignored := map[int64]bool{}
	for _, id := range settings.IgnoredHosts {
		ignored[id] = true
	}
	// Les sites dont la cible compte ; les autres n'ont que leur certificat et leur pare-feu.
	var sites []host.Host
	for _, h := range state.Hosts {
		if h.Enabled && h.Kind == host.KindProxy && !ignored[h.ID] {
			sites = append(sites, h)
		}
	}
	silent := s.lookConnectors(v, state, sites)
	s.lookTargets(ctx, v, sites, silent, now)
	s.lookRequests(v, state, sites, settings.WAFThreshold, now)
	s.lookCertificates(v, state)

	v.watch(Problem{Kind: Config}, s.sources.ConfigError())
	if s.sources.CrowdSec != nil {
		if c := s.sources.CrowdSec(ctx); c != crowdsec.Disabled {
			v.watch(Problem{Kind: CrowdSec, Detail: string(c)}, c != crowdsec.OK)
		}
	}
	if free, err := s.sources.FreeDisk(); err != nil {
		v.doubt(Disk, "")
	} else {
		v.watch(Problem{Kind: Disk, Count: int(free >> 20)}, free < minFreeDisk)
	}
	if err := s.lookBackups(ctx, v, now); err != nil {
		return nil, err
	}
	// Un arrêt pendant le tour a fait échouer des sondes : elles ne prouvent rien.
	return v, ctx.Err()
}

// lookBackups regarde l'âge de la dernière sauvegarde automatique vers chaque destination
// activée. Une destination nouvelle a le même délai.
func (s *Service) lookBackups(ctx context.Context, v *view, now time.Time) error {
	states, err := s.db.BackupStates(ctx)
	if err != nil {
		return err
	}
	for name, b := range states {
		// Une date du futur vient d'une horloge alors fausse : elle ne prouve rien.
		var last time.Time
		for _, at := range []time.Time{b.OKAt, b.Since} {
			if at.After(last) && !at.After(now.Add(24*time.Hour)) {
				last = at
			}
		}
		v.watch(Problem{Kind: Backup, Subject: BackupNames[name], Detail: b.Code}, now.Sub(last) > backupMinutes*s.minute)
	}
	return nil
}

// BackupNames nomme les destinations dans les messages et l'interface, dans toutes les langues.
var BackupNames = map[string]string{store.BackupFolder: "/backups", store.BackupSFTP: "SFTP", store.BackupS3: "S3", store.BackupWebDAV: "WebDAV"}

// lookConnectors regarde les connecteurs dont dépend un site surveillé ou un stream, et
// renvoie ceux qui se taisent.
func (s *Service) lookConnectors(v *view, state store.Snapshot, sites []host.Host) (silent map[int64]bool) {
	silent = map[int64]bool{}
	if s.sources.Connectors == nil {
		return silent
	}
	used := map[int64]bool{}
	for _, r := range connector.Routes(sites, state.Streams) {
		used[r.ConnectorID] = true
	}
	status := s.sources.Connectors()
	for _, c := range state.Connectors {
		silent[c.ID] = !status[c.ID].Connected
		if c.Enabled && used[c.ID] {
			v.watch(Problem{Kind: Connector, Subject: c.Name}, silent[c.ID])
		}
	}
	return silent
}

// destination est une cible à joindre, directement si remote est faux.
type destination struct {
	route  connector.Route
	remote bool
}

// lookTargets ouvre une connexion vers chaque cible, sans rien y envoyer. Une cible
// commune à plusieurs sites n'est jointe qu'une fois.
func (s *Service) lookTargets(ctx context.Context, v *view, sites []host.Host, silent map[int64]bool, now time.Time) {
	places := map[destination][]host.Host{}
	for _, h := range sites {
		r, remote := connector.HostRoute(h)
		if !remote {
			r.Target = targetOf(h)
		}
		if remote && silent[r.ConnectorID] {
			s.trouble[h.Domains[0]] = now
			if v.off[Connector] { // sinon, personne ne dirait que le site est coupé
				v.watch(Problem{Kind: Target, Subject: h.Domains[0], Detail: "unreachable"}, true)
			} else {
				v.doubt(Target, h.Domains[0]) // le connecteur, pas la cible
			}
			continue
		}
		if !v.off[Target] {
			d := destination{r, remote}
			places[d] = append(places[d], h)
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, maxDials)
	for d, hosts := range places {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			detail, sure := s.reach(ctx, d)
			mu.Lock()
			defer mu.Unlock()
			for _, h := range hosts {
				if !sure {
					v.doubt(Target, h.Domains[0])
					continue
				}
				v.watch(Problem{Kind: Target, Subject: h.Domains[0], Detail: detail}, detail != "")
				if detail != "" {
					s.trouble[h.Domains[0]] = now
				}
			}
		})
	}
	wg.Wait()
}

// reach joint d. detail dit pourquoi elle ne répond pas, "" si elle répond ; sure est
// faux si l'échec vient d'ailleurs.
func (s *Service) reach(ctx context.Context, d destination) (detail string, sure bool) {
	ctx, cancel := context.WithTimeout(ctx, s.dialDelay)
	defer cancel()
	var err error
	if d.remote {
		var c net.Conn
		if c, err = s.sources.Dial(ctx, d.route); err == nil {
			c.Close()
		}
	} else {
		err = s.dial(ctx, d.route.Target)
	}
	if err == nil {
		return "", true
	}
	var remote *tunnel.TargetError
	if errors.As(err, &remote) {
		switch remote.Code {
		case tunnel.CodeRefused:
			return "refused", true
		case tunnel.CodeTimeout:
			return "timeout", true
		case tunnel.CodeUnknownName:
			return "name", true
		case tunnel.CodeUnreachable:
			return "unreachable", true
		case tunnel.CodeNotAllowed:
			return "not_allowed", true
		}
		return "", false // connecteur absent, occupé ou incompris
	}
	var name *net.DNSError
	var network net.Error
	switch {
	case errors.As(err, &name):
		return "name", true
	case errors.Is(err, syscall.ECONNREFUSED), strings.Contains(err.Error(), "connection refused"):
		return "refused", true
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return "timeout", true
	}
	return "unreachable", true
}

// lookRequests juge les erreurs et les blocages des dix dernières minutes.
func (s *Service) lookRequests(v *view, state store.Snapshot, sites []host.Host, threshold int, now time.Time) {
	if s.sources.Requests == nil {
		return
	}
	recent := s.sources.Requests()
	for name, at := range s.trouble {
		if age := now.Sub(at); age < 0 || age > time.Duration(windowMinutes)*s.minute {
			delete(s.trouble, name)
		}
	}
	for _, h := range sites {
		site := h.Domains[0]
		if h.Log == host.LogOff { // pas compté : ni en panne, ni réparé
			continue
		}
		if _, ok := s.trouble[site]; ok {
			// Les erreurs viennent d'une panne déjà connue, et restent comptées dix
			// minutes après elle.
			v.doubt(Errors, site)
			continue
		}
		r := recent[site]
		v.watch(Problem{Kind: Errors, Subject: site, Count: r.Errors}, r.Errors >= minErrors && r.Errors*100 >= r.Total*errorPercent)
	}
	for _, h := range state.Hosts {
		if h.Enabled && h.Kind == host.KindProxy && h.Log != host.LogOff {
			site := h.Domains[0]
			v.watch(Problem{Kind: WAF, Subject: site, Count: recent[site].Blocked}, recent[site].Blocked >= max(threshold, 1))
		}
	}
}

// lookCertificates juge les certificats. S'ils sont illisibles, ceux des sites activés
// restent dans l'état où ils étaient.
func (s *Service) lookCertificates(v *view, state store.Snapshot) {
	list, err := s.sources.Certificates(state)
	if err != nil {
		for _, h := range state.Hosts {
			if h.Enabled && h.TLS != host.TLSNone {
				for _, d := range h.Domains {
					v.doubt(Certificate, d)
				}
			}
		}
		return
	}
	for _, c := range list {
		if c.State == "pending" { // pas de certificat, sans cause connue : au redémarrage, Caddy l'a oubliée
			v.doubt(Certificate, c.Domain)
			continue
		}
		present := c.State == "expired" || c.State == "expiring" || c.State == "failed"
		v.watch(Problem{Kind: Certificate, Subject: c.Domain, Detail: c.State}, present)
	}
}
