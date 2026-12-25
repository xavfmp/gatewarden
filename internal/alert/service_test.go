package alert

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gatewarden/internal/connector"
	"gatewarden/internal/crowdsec"
	"gatewarden/internal/host"
	"gatewarden/internal/logs"
	"gatewarden/internal/store"
	"gatewarden/internal/stream"
	"gatewarden/internal/tunnel"
)

// world est tout ce que les sondes regardent, que les tests abîment.
type world struct {
	mu         sync.Mutex
	down       map[string]error // cibles en panne, « hôte:port »
	dials      map[string]int
	offline    bool // connecteur muet
	certs      []CertState
	certsError error
	requests   map[string]logs.Recent
	refused    bool
	crowdsec   crowdsec.State
	free       uint64
	freeError  error
}

func (w *world) dial(_ context.Context, target string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.dials[target]++
	return w.down[target]
}

// rig est un service sur une vraie base, dont les tours sont lancés à la main.
type rig struct {
	*Service
	t   *testing.T
	w   *world
	db  *store.Store
	now time.Time
	got []*Message
}

func newRig(t *testing.T) *rig {
	db, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	w := &world{down: map[string]error{}, dials: map[string]int{}, requests: map[string]logs.Recent{}, crowdsec: crowdsec.OK, free: 50 << 30}
	r := &rig{t: t, w: w, db: db, now: time.Unix(1_800_000_000, 0)}
	r.start()
	return r
}

// start crée le service, comme au démarrage de Gatewarden.
func (r *rig) start() {
	w := r.w
	r.Service = New(r.db, Sources{
		Connectors: func() map[int64]tunnel.Status { return map[int64]tunnel.Status{1: {Connected: !w.offline}} },
		Dial: func(ctx context.Context, x connector.Route) (net.Conn, error) {
			if w.offline {
				return nil, &tunnel.TargetError{Code: tunnel.CodeOffline}
			}
			if err := w.dial(ctx, x.Target); err != nil {
				return nil, err
			}
			c, _ := net.Pipe()
			return c, nil
		},
		Certificates: func(store.Snapshot) ([]CertState, error) { return w.certs, w.certsError },
		Requests:     func() map[string]logs.Recent { return w.requests },
		ConfigError:  func() bool { return w.refused },
		CrowdSec:     func(context.Context) crowdsec.State { return w.crowdsec },
		FreeDisk:     func() (uint64, error) { return w.free, w.freeError },
	}, time.Minute)
	r.Service.now = func() time.Time { return r.now }
	r.Service.dial = func(ctx context.Context, target string) error { return w.dial(ctx, target) }
	r.Service.channels = func(store.AlertSettings) map[string]Channel { return map[string]Channel{"test": r} }
}

// Send retient les messages.
func (r *rig) Send(_ context.Context, _, _ string, m *Message) error {
	r.got = append(r.got, m)
	return nil
}

// change écrit dans la base.
func (r *rig) change(fn func(*sql.Tx) error) {
	r.t.Helper()
	if err := r.db.Tx(context.Background(), fn); err != nil {
		r.t.Fatal(err)
	}
}

// site ajoute un site vers target ; remote le fait passer par le connecteur 1.
func (r *rig) site(domain, target string, remote bool) *host.Host {
	h := &host.Host{Kind: host.KindProxy, Domains: []string{domain}, Scheme: "http", TargetHost: target, TargetPort: 80, TLS: host.TLSInternal, Enabled: true}
	r.change(func(tx *sql.Tx) error {
		if remote {
			id := int64(1)
			h.ConnectorID = &id
			if _, err := store.ConnectorIn(r.t.Context(), tx, 1); errors.Is(err, store.ErrNotFound) {
				private := connector.NewPrivateKey()
				if err := store.CreateConnector(r.t.Context(), tx, &connector.Connector{Name: "nas", Public: private.Public(), Shared: connector.NewSharedKey(), Enabled: true}); err != nil {
					return err
				}
			}
		}
		h.Normalize()
		return store.CreateHost(tx, h)
	})
	return h
}

// settings modifie les réglages.
func (r *rig) settings(fn func(*store.AlertSettings)) {
	a, err := r.db.AlertSettings(r.t.Context())
	if err != nil {
		r.t.Fatal(err)
	}
	fn(&a)
	r.change(func(tx *sql.Tx) error { return store.SaveAlertSettings(tx, &a) })
}

// run fait n tours et renvoie ce qui a été dit : « +a.fr/target » ouvert, « -… » réglé.
func (r *rig) run(n int) string {
	r.t.Helper()
	r.got = nil
	for range n {
		r.now = r.now.Add(time.Minute)
		if err := r.round(r.t.Context()); err != nil {
			r.t.Fatal(err)
		}
		r.sends.Wait()
	}
	var out []string
	for _, m := range r.got {
		for _, a := range m.New {
			out = append(out, "+"+a.Subject+"/"+a.Kind)
		}
		for _, a := range m.Solved {
			out = append(out, "-"+a.Subject+"/"+a.Kind)
		}
	}
	return strings.Join(out, " ")
}

func (r *rig) expect(n int, want string) {
	r.t.Helper()
	if got := r.run(n); got != want {
		r.t.Fatalf("%q, attendu %q", got, want)
	}
}

var refused = errors.New("connect: connection refused")

// TestTargets : qui est joint, combien de fois, et ce qu'on en conclut.
func TestTargets(t *testing.T) {
	r := newRig(t)
	r.site("a.fr", "app", false)
	r.site("b.fr", "app", false) // même cible
	off := r.site("off.fr", "arret", false)
	r.change(func(tx *sql.Tx) error { off.Enabled = false; return store.UpdateHost(tx, off) })
	ignored := r.site("ignore.fr", "eteint", false)
	r.settings(func(a *store.AlertSettings) { a.IgnoredHosts = []int64{ignored.ID} })
	r.change(func(tx *sql.Tx) error {
		return store.CreateHost(tx, &host.Host{Kind: host.KindRedirect, Domains: []string{"r.fr"}, RedirectURL: "https://a.fr", RedirectCode: 301, TLS: host.TLSNone, Enabled: true})
	})
	r.w.down["app:80"], r.w.down["eteint:80"], r.w.down["arret:80"] = refused, refused, refused
	r.expect(3, "+a.fr/target +b.fr/target")
	if fmt.Sprint(r.w.dials) != "map[app:80:3]" {
		t.Fatal(r.w.dials)
	}
	if a := r.got[0].New[0]; a.Detail != "refused" {
		t.Fatal(a)
	}
	delete(r.w.down, "app:80")
	r.expect(3, "-a.fr/target -b.fr/target")
	r.settings(func(a *store.AlertSettings) { a.Off = []string{Target} })
	before := r.w.dials["app:80"]
	r.expect(3, "")
	if r.w.dials["app:80"] != before {
		t.Fatal("cible jointe alors que l'alerte est coupée")
	}
}

// TestConnector : un connecteur muet donne un seul message, et n'accuse pas ses cibles,
// ni pendant, ni à cause des erreurs qui en restent.
func TestConnector(t *testing.T) {
	r := newRig(t)
	r.site("a.fr", "app", true)
	b := r.site("b.fr", "app2", true)
	r.expect(3, "")
	if r.w.dials["app:80"] != 3 {
		t.Fatal(r.w.dials)
	}
	r.w.offline = true
	r.w.requests["a.fr"] = logs.Recent{Total: 100, Errors: 90}
	r.expect(10, "+nas/connector")
	r.w.offline = false
	r.w.requests["a.fr"] = logs.Recent{Total: 100, Errors: 60} // restes de la panne
	r.expect(8, "-nas/connector")
	r.w.requests["a.fr"] = logs.Recent{}
	r.expect(15, "")
	r.w.requests["a.fr"] = logs.Recent{Total: 100, Errors: 60} // une vraie panne, cette fois
	r.expect(1, "+a.fr/errors")

	// Tous ses sites exclus : la machine est éteinte exprès.
	r.settings(func(a *store.AlertSettings) { a.IgnoredHosts = []int64{1, b.ID} })
	r.w.offline = true
	r.expect(10, "")
	// Un stream suffit à le rendre utile.
	id := int64(1)
	r.change(func(tx *sql.Tx) error {
		return store.CreateStream(tx, &stream.Stream{Name: "jeu", Protocol: "tcp", ListenPort: 4000, TargetHost: "app", TargetPort: 1, ConnectorID: &id, Enabled: true})
	})
	r.expect(7, "+nas/connector")
}

// TestOtherProbes : certificats, erreurs, pare-feu, configuration, CrowdSec, disque.
func TestOtherProbes(t *testing.T) {
	r := newRig(t)
	r.site("a.fr", "app", false)
	r.w.certs = []CertState{{"a.fr", "expiring"}, {"b.fr", "valid"}, {"c.fr", "pending"}}
	r.expect(11, "+a.fr/certificate")
	r.w.certs[0].State = "valid"
	r.expect(1, "-a.fr/certificate")

	for _, c := range []struct {
		recent logs.Recent
		want   string
	}{
		{logs.Recent{Total: 100, Errors: 19}, ""},
		{logs.Recent{Total: 300, Errors: 29}, ""},
		{logs.Recent{Total: 100, Blocked: 99}, ""},
		{logs.Recent{Total: 20, Errors: 20}, "+a.fr/errors"},
		{logs.Recent{Total: 100, Blocked: 100}, "+a.fr/waf"},
	} {
		r.w.requests["a.fr"] = c.recent
		r.expect(1, c.want)
	}
	r.w.requests["a.fr"] = logs.Recent{}
	r.expect(40, "-a.fr/errors -a.fr/waf")
	r.expect(60, "") // six messages dans l'heure : le suivant attendrait
	r.settings(func(a *store.AlertSettings) { a.WAFThreshold = 10 })
	r.w.requests["a.fr"] = logs.Recent{Total: 100, Blocked: 10}
	r.expect(1, "+a.fr/waf")
	r.w.requests = map[string]logs.Recent{"supprime.fr": {Total: 50, Errors: 50}} // site qui n'existe plus
	r.expect(31, "-a.fr/waf")

	r.w.refused, r.w.free, r.w.crowdsec = true, 100<<20, crowdsec.BadKey
	r.expect(1, "+/config +/disk")
	r.expect(10, "+/crowdsec")
	r.w.refused, r.w.free, r.w.crowdsec = false, 50<<30, crowdsec.Disabled // CrowdSec retiré
	r.expect(12, "-/config -/disk")
}

// TestBrokenProbe : une sonde qui échoue elle-même ne crée ni ne ferme rien.
func TestBrokenProbe(t *testing.T) {
	r := newRig(t)
	r.site("a.fr", "app", false)
	r.w.certs, r.w.free = []CertState{{"a.fr", "expired"}}, 1
	r.expect(11, "+/disk +a.fr/certificate")
	r.w.certsError, r.w.freeError = errors.New("illisible"), errors.New("illisible")
	r.w.certs, r.w.free = nil, 50<<30
	r.expect(20, "")
	r.w.certsError, r.w.freeError = nil, nil
	r.w.certs = []CertState{{"a.fr", "valid"}}
	if got := r.run(12); got != "-a.fr/certificate -/disk" {
		t.Fatal(got)
	}
}

// TestSilentEnd : site supprimé, désactivé, ou alerte coupée : fermée sans « réparé ».
func TestSilentEnd(t *testing.T) {
	r := newRig(t)
	a, b := r.site("a.fr", "app", false), r.site("b.fr", "app", false)
	r.site("c.fr", "app", false)
	r.w.down["app:80"] = refused
	r.expect(3, "+a.fr/target +b.fr/target +c.fr/target")
	r.change(func(tx *sql.Tx) error { return store.DeleteHost(tx, a.ID, a.Version) })
	r.change(func(tx *sql.Tx) error { b.Enabled = false; return store.UpdateHost(tx, b) })
	r.expect(5, "")
	if open, _ := r.db.OpenAlerts(t.Context()); len(open) != 1 || open[0].Subject != "c.fr" {
		t.Fatal(open)
	}
	r.settings(func(s *store.AlertSettings) { s.Off = []string{Target} })
	r.expect(5, "")
	if open, _ := r.db.OpenAlerts(t.Context()); len(open) != 0 {
		t.Fatal(open)
	}
}

// TestCertificateForgotten : au redémarrage, Caddy a oublié ses échecs. Sans certificat
// valide, rien n'est réglé.
func TestCertificateForgotten(t *testing.T) {
	r := newRig(t)
	r.site("a.fr", "app", false)
	r.w.certs = []CertState{{"a.fr", "failed"}}
	r.expect(62, "+a.fr/certificate")
	r.start()
	r.w.certs = []CertState{{"a.fr", "pending"}}
	r.expect(30, "")
	r.w.certs = []CertState{{"a.fr", "valid"}}
	r.expect(3, "-a.fr/certificate")
}

// TestNewChannel : un canal réglé pendant une panne en est averti, pas les autres.
func TestNewChannel(t *testing.T) {
	r := newRig(t)
	r.site("a.fr", "app", false)
	r.w.down["app:80"] = refused
	real := r.channels
	r.channels = func(store.AlertSettings) map[string]Channel { return map[string]Channel{"panne": failing{}} }
	r.expect(10, "")
	r.settings(func(*store.AlertSettings) {})
	r.channels = real
	r.expect(1, "+a.fr/target")
	r.settings(func(*store.AlertSettings) {})
	r.expect(5, "")
}

// TestStale : ce qui attend un canal en panne ne part plus si le site n'existe plus.
func TestStale(t *testing.T) {
	r := newRig(t)
	a := r.site("a.fr", "app", false)
	r.site("b.fr", "app", false)
	r.w.down["app:80"] = refused
	broken := true
	r.channels = func(store.AlertSettings) map[string]Channel {
		if broken {
			return map[string]Channel{"test": failing{}}
		}
		return map[string]Channel{"test": r}
	}
	r.expect(4, "")
	r.change(func(tx *sql.Tx) error { return store.DeleteHost(tx, a.ID, a.Version) })
	r.expect(2, "")
	broken = false
	r.expect(20, "+b.fr/target")
}

// TestLogOff : un site dont on ne compte plus les requêtes ne passe pas pour réparé.
func TestLogOff(t *testing.T) {
	r := newRig(t)
	h := r.site("a.fr", "app", false)
	r.w.requests["a.fr"] = logs.Recent{Total: 200, Errors: 100, Blocked: 100}
	r.expect(1, "+a.fr/errors +a.fr/waf")
	r.w.requests = map[string]logs.Recent{}
	r.change(func(tx *sql.Tx) error { h.Log = host.LogOff; return store.UpdateHost(tx, h) })
	r.expect(40, "")
	if open, _ := r.db.OpenAlerts(t.Context()); len(open) != 0 {
		t.Fatal(open)
	}
}

// TestConnectorOff : l'alerte des connecteurs coupée, leurs sites préviennent eux-mêmes.
func TestConnectorOff(t *testing.T) {
	r := newRig(t)
	r.site("a.fr", "app", true)
	r.settings(func(a *store.AlertSettings) { a.Off = []string{Connector} })
	r.w.offline = true
	r.expect(3, "+a.fr/target")
}

// TestRestart : après un redémarrage, ce qui a été annoncé ne l'est pas deux fois ; ce
// qui n'a pas pu l'être l'est.
func TestRestart(t *testing.T) {
	r := newRig(t)
	r.site("a.fr", "app", false)
	r.w.down["app:80"] = refused
	r.expect(3, "+a.fr/target")
	r.start()
	r.expect(20, "")
	delete(r.w.down, "app:80")
	r.start()
	r.expect(3, "-a.fr/target")

	r.w.down["app:80"] = refused
	r.channels = func(store.AlertSettings) map[string]Channel { return map[string]Channel{"panne": failing{}} }
	r.expect(3, "")
	if s := r.Status()["panne"]; s.Code != CodeTimeout || s.At != r.now.Unix() {
		t.Fatal(s)
	}
	r.start()
	r.expect(1, "+a.fr/target")
}

// failing est un canal en panne.
type failing struct{}

func (failing) Send(context.Context, string, string, *Message) error {
	return &SendError{Code: CodeTimeout}
}

// TestNoChannel : sans canal, rien n'est annoncé ; les alertes restent visibles, et
// partent dès qu'un canal est réglé.
func TestNoChannel(t *testing.T) {
	r := newRig(t)
	r.site("a.fr", "app", false)
	r.w.down["app:80"] = refused
	real := r.channels
	r.channels = channels
	r.expect(5, "")
	if open, _ := r.db.OpenAlerts(t.Context()); len(open) != 1 || !open[0].Told.IsZero() {
		t.Fatal(open)
	}
	r.channels = real
	r.expect(1, "+a.fr/target")
}

// TestCancelledRound : un arrêt pendant un tour ne fait accuser personne.
func TestCancelledRound(t *testing.T) {
	r := newRig(t)
	r.site("a.fr", "app", false)
	r.w.down["app:80"] = refused
	r.run(2)
	ctx, cancel := context.WithCancel(t.Context())
	r.dial = func(context.Context, string) error { cancel(); return context.Canceled }
	r.now = r.now.Add(time.Minute)
	if err := r.round(ctx); err == nil {
		t.Fatal("tour interrompu, tenu pour bon")
	}
	if open, _ := r.db.OpenAlerts(t.Context()); len(open) != 0 {
		t.Fatal(open)
	}
}

// TestManyTargets : cent cibles muettes tiennent dans la minute, sans ouvrir cent
// connexions à la fois.
func TestManyTargets(t *testing.T) {
	r := newRig(t)
	for i := range 100 {
		r.site(fmt.Sprintf("s%d.fr", i), fmt.Sprintf("app%d", i), false)
	}
	var at, most atomic.Int64
	r.dialDelay = 50 * time.Millisecond // cent fois moins qu'en vrai
	r.dial = func(ctx context.Context, _ string) error {
		n := at.Add(1)
		defer at.Add(-1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		<-ctx.Done()
		return ctx.Err()
	}
	start := time.Now()
	r.run(1)
	if took := time.Since(start); took > 450*time.Millisecond || most.Load() != 16 {
		t.Fatal(took, most.Load())
	}
}

// TestRun : des tours réguliers, jamais deux à la fois, un signe de vie, un arrêt rapide
// même pendant un envoi.
func TestRun(t *testing.T) {
	r := newRig(t)
	r.site("a.fr", "app", false)
	s, got := webServer(t, 200)
	r.settings(func(a *store.AlertSettings) {
		a.Heartbeat.Enabled, a.Secrets.HeartbeatURL = true, s.URL+"/vie"
	})
	r.minute, r.Service.now = 10*time.Millisecond, time.Now
	var inside, twice atomic.Int64
	r.dial = func(context.Context, string) error {
		if inside.Add(1) > 1 {
			twice.Add(1)
		}
		defer inside.Add(-1)
		time.Sleep(15 * time.Millisecond) // plus long qu'une minute
		return refused
	}
	stuck := make(chan struct{})
	r.channels = func(store.AlertSettings) map[string]Channel { return map[string]Channel{"lent": slow{stuck}} }
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { r.Run(ctx); close(ended) }()
	select {
	case <-stuck:
	case <-time.After(5 * time.Second):
		t.Fatal("aucun envoi")
	}
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("arrêt trop long")
	}
	if n := len(got()); twice.Load() != 0 || n < 2 || n > 12 {
		t.Fatal(twice.Load(), n)
	}
}

// slow ne finit jamais d'envoyer.
type slow struct{ started chan struct{} }

func (s slow) Send(ctx context.Context, _, _ string, _ *Message) error {
	close(s.started)
	<-ctx.Done()
	return &SendError{Code: CodeTimeout}
}

// TestHeartbeatStops : le signe de vie se tait si le tour n'aboutit plus.
func TestHeartbeatStops(t *testing.T) {
	r := newRig(t)
	s, got := webServer(t, 200)
	r.settings(func(a *store.AlertSettings) {
		a.Heartbeat.Enabled, a.Secrets.HeartbeatURL = true, s.URL
	})
	r.run(11)
	if n := len(got()); n != 3 { // minutes 1, 6 et 11
		t.Fatal(n)
	}
	r.db.Close()
	for range 10 {
		r.now = r.now.Add(time.Minute)
		if r.round(t.Context()) == nil {
			t.Fatal("base fermée, tour réussi")
		}
	}
	r.sends.Wait()
	if n := len(got()); n != 3 {
		t.Fatal(n)
	}
}

// TestBackups : trente heures sans sauvegarde, puis une réussite ; rien sans destination.
func TestBackups(t *testing.T) {
	r := newRig(t)
	r.expect(3, "")
	r.change(func(tx *sql.Tx) error {
		a, err := store.AutoBackupIn(t.Context(), tx)
		if err != nil {
			return err
		}
		a.S3.Enabled = true
		return store.SaveAutoBackup(tx, &a, nil, r.now)
	})
	r.now = r.now.Add(29 * time.Hour)
	r.expect(40, "")
	r.now = r.now.Add(time.Hour)
	token := func() int64 {
		states, _ := r.db.BackupStates(t.Context())
		return states[store.BackupS3].Token
	}
	r.db.BackupFailed(t.Context(), store.BackupS3, token(), "backup_auth", r.now)
	r.expect(31, "+S3/backup")
	if title, body := r.got[0].Text("fr", time.UTC); title != "Gatewarden : aucune sauvegarde vers S3 depuis plus de 30 heures" || !strings.Contains(body, "(accès refusé)") {
		t.Error(title, body)
	}
	r.db.BackupDone(t.Context(), store.BackupS3, token(), "x", 1, "", r.now)
	r.expect(3, "-S3/backup")
}

// TestBackupsWrongClock : une réussite notée par une horloge en avance d'un an ne rassure
// personne : la destination qui échoue ensuite est signalée.
func TestBackupsWrongClock(t *testing.T) {
	r := newRig(t)
	r.change(func(tx *sql.Tx) error {
		a, err := store.AutoBackupIn(t.Context(), tx)
		if err != nil {
			return err
		}
		a.S3.Enabled = true
		return store.SaveAutoBackup(tx, &a, nil, r.now)
	})
	states, _ := r.db.BackupStates(t.Context())
	r.db.BackupDone(t.Context(), store.BackupS3, states[store.BackupS3].Token, "x", 1, "", r.now.AddDate(1, 0, 0))
	r.now = r.now.Add(31 * time.Hour)
	r.expect(31, "+S3/backup")
}

// TestKindsKnown : chaque sorte a sa place dans les messages.
func TestKindsKnown(t *testing.T) {
	for _, k := range []string{Connector, Target, Certificate, Errors, WAF, Config, CrowdSec, Disk, Backup} {
		if !slices.Contains(Kinds, k) {
			t.Error(k)
		}
	}
}
