package api

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/caddycfg"
	"gatewarden/internal/crowdsec"
	"gatewarden/internal/store"
)

// fakeCrowdSec remplace CrowdSec et ce que Caddy en sait.
type fakeCrowdSec struct {
	state     crowdsec.State
	populated bool
}

func (f fakeCrowdSec) State(context.Context) crowdsec.State { return f.state }
func (f fakeCrowdSec) Bans(context.Context, time.Time) ([]crowdsec.Ban, error) {
	if f.state != crowdsec.OK {
		return nil, errors.New("panne")
	}
	return []crowdsec.Ban{{Address: "198.51.100.7", Reason: "essai", Until: 5}}, nil
}
func (f fakeCrowdSec) CrowdSecInfo(context.Context) (int, bool, error) { return 12, f.populated, nil }

// securityClient ouvre une session sur un routeur où CrowdSec est f.
func securityClient(t *testing.T, f fakeCrowdSec) (*client, *fakeEngine) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	engine := &fakeEngine{}
	var o caddycfg.Options
	if f.state != crowdsec.Disabled {
		o.CrowdSec = &caddycfg.CrowdSec{URL: "http://x", Key: "la-clé-secrète"}
	}
	s := NewService(db, engine, o)
	c := &client{remote: "192.168.1.2:4000", h: NewRouter(s, RouterConfig{SetupToken: "jeton", CrowdSec: f, Blocklist: f,
		WAFEvents: fakeEvents{}, FreeDisk: func() (uint64, error) { return 900 << 20, nil }, SharedAddress: func() string { return "172.18.0.1" }})}
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	c.expect(t, "POST", "/api/login", loginBody, 200, "")
	return c, engine
}

// TestSecurityStatus : ce que montre l'interface dans chaque situation.
func TestSecurityStatus(t *testing.T) {
	for _, tc := range []struct {
		f    fakeCrowdSec
		want string
	}{
		{fakeCrowdSec{crowdsec.OK, true}, `"crowdsec":{"active":12,"populated":true,"protected":1,"sharedAddress":"172.18.0.1","state":"ok"}`},
		{fakeCrowdSec{crowdsec.Unreachable, false}, `"crowdsec":{"active":12,"populated":false,"protected":1,"sharedAddress":"172.18.0.1","state":"unreachable"}`},
		{fakeCrowdSec{crowdsec.BadKey, false}, `"state":"bad_key"`},
		// Hôte protégé, mais CrowdSec n'est plus réglé.
		{fakeCrowdSec{crowdsec.Disabled, false}, `"crowdsec":{"active":0,"populated":false,"protected":1,"sharedAddress":"","state":"disabled"}`},
	} {
		c, _ := securityClient(t, tc.f)
		c.expect(t, "POST", "/api/hosts", strings.Replace(protectedBody("a.fr", "[]"), `"waf"`, `"crowdsec":true,"waf"`, 1), 201, "")
		c.expect(t, "POST", "/api/hosts", strings.Replace(protectedBody("b.fr", "[]"), `"block"`, `"observe"`, 1), 201, "")
		c.expect(t, "POST", "/api/hosts", strings.Replace(strings.Replace(protectedBody("c.fr", "[]"), `"enabled":true`, `"enabled":false`, 1), `"waf"`, `"crowdsec":true,"waf"`, 1), 201, "")
		got := c.list(t, "/api/security/status")
		if !strings.Contains(got, tc.want) || !strings.Contains(got, `"waf":{"blocked":3,"diskLow":true,"observed":4,"observing":1,"protected":1}`) {
			t.Errorf("%s : %s", tc.f.state, got)
		}
	}
}

// TestSecurityBans : la liste, ou une erreur claire si CrowdSec est en panne.
func TestSecurityBans(t *testing.T) {
	c, _ := securityClient(t, fakeCrowdSec{state: crowdsec.OK})
	if got := c.list(t, "/api/security/bans"); !strings.Contains(got, `{"address":"198.51.100.7","reason":"essai","until":5,"country":"","allowed":false}`) {
		t.Error(got)
	}
	c, _ = securityClient(t, fakeCrowdSec{state: crowdsec.Unreachable})
	c.expect(t, "GET", "/api/security/bans", "", 502, "crowdsec_unavailable")
	c.cookie = nil
	c.expect(t, "GET", "/api/security/bans", "", 401, "")
	c.expect(t, "GET", "/api/security/status", "", 401, "")
}

// TestCrowdSecKeyHidden : un refus de Caddy qui citerait la clé ne la montre pas.
func TestCrowdSecKeyHidden(t *testing.T) {
	c, engine := securityClient(t, fakeCrowdSec{state: crowdsec.OK})
	engine.reject = "clé la-clé-secrète refusée"
	out := c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 422, "config_rejected")
	if detail, _ := out["detail"].(string); detail == "" || strings.Contains(detail, "secrète") {
		t.Error(out)
	}
}
