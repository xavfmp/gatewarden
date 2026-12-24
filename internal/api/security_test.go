package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/waf"
)

// fakeEvents remplace le relevé des journaux.
type fakeEvents []waf.Event

func (f fakeEvents) Recent() []waf.Event         { return f }
func (f fakeEvents) Counts(time.Time) (int, int) { return 3, 4 }

// protectedBody est la saisie d'un hôte protégé par le WAF.
func protectedBody(domain, exclusions string) string {
	return fmt.Sprintf(`{"domains":[%q],"scheme":"http","targetHost":"app","targetPort":80,"tls":"internal","enabled":true,"waf":"block","wafExclusions":%s}`, domain, exclusions)
}

// TestSecurityEvents : les événements désignent l'hôte qui sert ce nom, joker
// compris, et disent ce qu'on peut écarter ou ce qui l'est déjà.
func TestSecurityEvents(t *testing.T) {
	s, _ := newService(t)
	c := &client{remote: "192.168.1.2:4000", h: NewRouter(s, RouterConfig{SetupToken: "jeton", WAFEvents: fakeEvents{
		{Ref: "r1", Host: "x.b.fr", Rules: []waf.Rule{{ID: 942100}, {ID: 920350}, {ID: 1001}}},
		{Ref: "r2", Host: "a.b.fr", Rules: []waf.Rule{}},
		{Ref: "r3", Host: "parti.fr", Rules: []waf.Rule{}},
	}})}
	c.expect(t, "GET", "/api/security/events", "", 401, "")
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	c.expect(t, "POST", "/api/login", loginBody, 200, "")
	c.expect(t, "POST", "/api/hosts", protectedBody("*.b.fr", "[920350]"), 201, "")
	c.expect(t, "POST", "/api/hosts", hostBody("a.b.fr", 0), 201, "")
	var got []struct {
		Ref         string
		HostID      int64
		HostVersion int
		Rules       []struct {
			ID                   int
			Excludable, Excluded bool
		}
	}
	if err := json.Unmarshal([]byte(c.list(t, "/api/security/events")), &got); err != nil || len(got) != 3 {
		t.Fatal(err, got)
	}
	if got[0].HostID != 1 || got[0].HostVersion != 1 || got[1].HostID != 2 || got[2].HostID != 0 {
		t.Errorf("%+v", got)
	}
	r := got[0].Rules
	if !r[0].Excludable || r[0].Excluded || !r[1].Excluded || r[2].Excludable {
		t.Errorf("%+v", r)
	}
}

// TestExcludeRule : écarter une règle modifie l'hôte, est journalisé, et refuse
// une règle ou une version qui ne convient pas.
func TestExcludeRule(t *testing.T) {
	c, f, _, _ := signedIn(t)
	c.expect(t, "POST", "/api/hosts", protectedBody("a.fr", "[]"), 201, "")
	const path = "/api/hosts/1/waf-exclusions"
	c.expect(t, "POST", path, `{"rule":949110,"version":1}`, 422, "invalid_rule")
	c.expect(t, "POST", path, `{"rule":942100,"version":7}`, 409, "stale")
	c.expect(t, "POST", "/api/hosts/9/waf-exclusions", `{"rule":942100,"version":1}`, 404, "not_found")
	if out := c.expect(t, "POST", path, `{"rule":942100,"version":1}`, 200, ""); out["version"] != float64(2) {
		t.Error(out)
	}
	// Déjà écartée : rien ne change, même depuis une page un peu ancienne.
	if out := c.expect(t, "POST", path, `{"rule":942100,"version":1}`, 200, ""); out["version"] != float64(2) {
		t.Error(out)
	}
	out := c.expect(t, "POST", path, `{"rule":920350,"version":2}`, 200, "")
	if fmt.Sprint(out["wafExclusions"]) != "[920350 942100]" || !strings.Contains(f.last(), "SecRuleRemoveById 920350") {
		t.Error(out)
	}
	audit := c.list(t, "/api/audit")
	if strings.Count(audit, "host.waf_exclusion") != 2 || !strings.Contains(audit, "wafExclusions: [] → [942100]") {
		t.Error(audit)
	}
	c.csrf = "faux"
	c.expect(t, "POST", path, `{"rule":942101,"version":3}`, 403, "")
}
