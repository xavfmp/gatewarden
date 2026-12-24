package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"gatewarden/internal/connector"
	"gatewarden/internal/settings"
	"gatewarden/internal/tunnel"
)

// fakeTunnels note ce qu'on lui demande, dans l'ordre, avec les chargements de Caddy.
type fakeTunnels struct {
	port   int
	err    error
	engine *fakeEngine
	calls  []string
	state  tunnel.State
	status map[int64]tunnel.Status
	dial   func(connector.Route) (net.Conn, error)
}

func (f *fakeTunnels) Port() int  { return f.port }
func (f *fakeTunnels) Err() error { return f.err }
func (f *fakeTunnels) Open(routes []connector.Route) (map[connector.Route]string, error) {
	out := map[connector.Route]string{}
	for _, r := range routes {
		out[r] = fmt.Sprintf("unix//s/%d-%s-%s", r.ConnectorID, r.Network, r.Target)
	}
	f.calls = append(f.calls, fmt.Sprintf("open %d après %d", len(routes), len(f.engine.configs)))
	return out, nil
}
func (f *fakeTunnels) Apply(s tunnel.State) error {
	f.calls = append(f.calls, fmt.Sprintf("apply %d/%d après %d", len(s.Connectors), len(s.Routes), len(f.engine.configs)))
	f.state = s
	return f.err
}
func (f *fakeTunnels) Status() map[int64]tunnel.Status { return f.status }
func (f *fakeTunnels) Dial(_ context.Context, r connector.Route) (net.Conn, error) {
	return f.dial(r)
}

// withTunnels est signedIn, avec de faux tunnels.
func withTunnels(t *testing.T) (*client, *fakeEngine, *fakeTunnels, *Service) {
	c, f, s, _ := signedIn(t)
	tunnels := &fakeTunnels{port: 51820, engine: f}
	s.Tunnels = tunnels
	c.h = NewRouter(s, RouterConfig{StreamPorts: settings.PortRange{First: 20000, Last: 20009}, AdminPort: 81, ConnectorImage: "image:0.5"})
	return c, f, tunnels, s
}

// remoteHost est la saisie d'un site distant.
func remoteHost(domain string, connector, version int) string {
	return strings.Replace(hostBody(domain, version), `{`, fmt.Sprintf(`{"connectorId":%d,`, connector), 1)
}

// TestConnectorsAPI : adresse publique, création, jeton utilisable montré une seule
// fois, renouvellement, suppression refusée tant qu'un site en dépend.
func TestConnectorsAPI(t *testing.T) {
	c, _, tunnels, s := withTunnels(t)
	c.expect(t, "POST", "/api/connectors", `{"name":"maison"}`, 422, "validation") // adresse publique absente
	if len(tunnels.state.Connectors) != 0 {
		t.Fatal("connecteur gardé")
	}
	c.expect(t, "PUT", "/api/connectors/settings", `{"endpoint":"localhost","version":1}`, 422, "validation")
	if out := c.expect(t, "PUT", "/api/connectors/settings", `{"endpoint":" VPN.exemple.fr ","version":1}`, 200, ""); out["endpoint"] != "vpn.exemple.fr:51820" || out["version"] != float64(2) {
		t.Fatal(out)
	}
	c.expect(t, "PUT", "/api/connectors/settings", `{"endpoint":"a.fr","version":1}`, 409, "stale")

	out := c.expect(t, "POST", "/api/connectors", `{"name":" maison ","lang":"fr"}`, 201, "")
	text := out["token"].(string)
	token, err := connector.ParseToken(text)
	if err != nil {
		t.Fatal(err)
	}
	got := tunnels.state.Connectors[0]
	if token.Private.Public() != got.Public || token.Shared != got.Shared || token.Address != got.Address || token.Server != tunnels.state.Key.Public() || token.Endpoint != "vpn.exemple.fr:51820" {
		t.Fatal("jeton qui ne va pas avec la base")
	}
	compose := out["compose"].(string)
	for _, part := range []string{"# Connecteur Gatewarden « maison »", "image: image:0.5\n", "GATEWARDEN_TOKEN: " + text + "\n", "cap_drop: [ALL]", "read_only: true"} {
		if !strings.Contains(compose, part) {
			t.Errorf("absent : %s\n%s", part, compose)
		}
	}
	if strings.Contains(compose, "ports:") {
		t.Error("port publié")
	}
	c.expect(t, "POST", "/api/connectors", `{"name":"maison"}`, 409, "name_taken")
	c.expect(t, "POST", "/api/connectors", `{"name":""}`, 422, "validation")

	c.expect(t, "POST", "/api/hosts", remoteHost("a.fr", 1, 0), 201, "")
	c.expect(t, "POST", "/api/hosts", remoteHost("b.fr", 9, 0), 422, "validation")
	if out := c.expect(t, "DELETE", "/api/connectors/1?version=1", "", 409, "connector_in_use"); out["detail"] != "a.fr" {
		t.Error(out)
	}
	if out := c.expect(t, "PUT", "/api/connectors/1", `{"name":"chalet","enabled":false,"version":1}`, 200, ""); out["version"] != float64(2) {
		t.Error(out)
	}
	if now := tunnels.state.Connectors[0]; now.Enabled || now.Public != got.Public || now.Name != "chalet" {
		t.Error("clés changées par un simple renommage")
	}
	c.expect(t, "POST", "/api/connectors/1/renew", `{"version":1}`, 409, "stale")
	renewed := c.expect(t, "POST", "/api/connectors/1/renew", `{"version":2,"lang":"en"}`, 200, "")
	again, err := connector.ParseToken(renewed["token"].(string))
	if err != nil || again.Private == token.Private || again.Shared == token.Shared || again.Address != token.Address || tunnels.state.Connectors[0].Public != again.Private.Public() {
		t.Error("jeton non renouvelé", err)
	}
	if !strings.Contains(renewed["compose"].(string), `Gatewarden connector "chalet"`) {
		t.Error(renewed["compose"])
	}
	c.expect(t, "POST", "/api/connectors/9/renew", `{"version":1}`, 404, "not_found")

	// Aucune clé ailleurs : liste, sites, journal des changements, configuration de Caddy.
	stored, _ := s.store.ConnectorSettings(t.Context())
	all := c.list(t, "/api/connectors") + c.list(t, "/api/hosts") + c.list(t, "/api/audit") + strings.Join(tunnels.engine.configs, "")
	for _, k := range []connector.Key{stored.Private, stored.Private.Public(), token.Private, token.Shared, got.Public, again.Private, again.Shared} {
		if strings.Contains(all, k.Encode()) || strings.Contains(all, k.Hex()) {
			t.Error("clé visible")
		}
	}
	// Ni dans les journaux, si un message venait à les citer.
	for _, k := range []connector.Key{stored.Private, again.Shared} {
		if got := s.Secrets.Redact(k.Encode() + " " + k.Hex()); strings.Contains(got, k.Encode()) || strings.Contains(got, k.Hex()) {
			t.Error("clé non masquée")
		}
	}
	if strings.Contains(all, "gwc1_") {
		t.Error("jeton visible")
	}
	c.expect(t, "DELETE", "/api/hosts/1?version=1", "", 200, "")
	c.expect(t, "DELETE", "/api/connectors/1?version=1", "", 409, "stale")
	c.expect(t, "DELETE", "/api/connectors/1?version=3", "", 200, "")
	if len(tunnels.state.Connectors) != 0 {
		t.Error("connecteur encore admis")
	}
}

// TestConnectorsList : port fermé ou pris, état, sites, version à mettre à jour.
func TestConnectorsList(t *testing.T) {
	c, _, tunnels, _ := withTunnels(t)
	c.expect(t, "PUT", "/api/connectors/settings", `{"endpoint":"a.fr","version":1}`, 200, "")
	c.expect(t, "POST", "/api/connectors", `{"name":"x"}`, 201, "")
	c.expect(t, "POST", "/api/hosts", remoteHost("a.fr", 1, 0), 201, "")
	c.expect(t, "POST", "/api/streams", strings.Replace(streamBody("udp", 20000, 0), `{`, `{"connectorId":1,`, 1), 201, "")
	tunnels.status = map[int64]tunnel.Status{1: {Connected: true, Version: "0.4.9"}}
	var out struct {
		Port       *int
		Error      string
		Connectors []struct {
			Outdated bool
			Users    []string
			Status   tunnel.Status
		}
	}
	read := func() {
		t.Helper()
		if err := json.Unmarshal([]byte(c.list(t, "/api/connectors")), &out); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if x := out.Connectors[0]; out.Port == nil || *out.Port != 51820 || out.Error != "" || !x.Outdated || !x.Status.Connected || !reflect.DeepEqual(x.Users, []string{"a.fr", "Base"}) {
		t.Fatalf("%+v", out)
	}
	tunnels.err, tunnels.status[1] = errors.New("pris"), tunnel.Status{Version: "dev"}
	if read(); out.Error != "connector_port" || out.Connectors[0].Outdated {
		t.Errorf("%+v", out)
	}
	tunnels.port = 0
	if read(); out.Port != nil {
		t.Errorf("%+v", out)
	}
	c.expect(t, "POST", "/api/connectors", `{"name":"y"}`, 409, "connectors_disabled")
	c.expect(t, "PUT", "/api/connectors/settings", `{"endpoint":"b.fr","version":2}`, 409, "connectors_disabled")
}

// TestApplyOrder : les portes s'ouvrent avant Caddy et se ferment après ; un
// changement refusé remet les tunnels comme avant.
func TestApplyOrder(t *testing.T) {
	c, f, tunnels, _ := withTunnels(t)
	c.expect(t, "PUT", "/api/connectors/settings", `{"endpoint":"a.fr","version":1}`, 200, "")
	c.expect(t, "POST", "/api/connectors", `{"name":"x"}`, 201, "")
	n := len(f.configs)
	tunnels.calls = nil
	c.expect(t, "POST", "/api/hosts", remoteHost("a.fr", 1, 0), 201, "")
	if want := []string{fmt.Sprintf("open 1 après %d", n), fmt.Sprintf("apply 1/1 après %d", n+1)}; !reflect.DeepEqual(tunnels.calls, want) {
		t.Errorf("%q, attendu %q", tunnels.calls, want)
	}
	if !strings.Contains(f.last(), `"dial":"unix//s/1-tcp-`) {
		t.Error(f.last())
	}
	tunnels.calls = nil
	f.reject = "non"
	c.expect(t, "POST", "/api/hosts", remoteHost("b.fr", 1, 0), 422, "config_rejected")
	if want := []string{fmt.Sprintf("open 2 après %d", n+1), fmt.Sprintf("apply 1/1 après %d", n+1)}; !reflect.DeepEqual(tunnels.calls, want) {
		t.Errorf("%q, attendu %q", tunnels.calls, want)
	}
	f.reject = ""
	f.lose = true
	c.expect(t, "DELETE", "/api/hosts/1?version=1", "", 500, "internal")
	if len(tunnels.state.Routes) != 1 {
		t.Error("porte fermée alors que le site est resté")
	}
}

// TestConnectorTest : la raison de l'échec, et le stream qui ramènerait à
// l'administration par un connecteur voisin.
func TestConnectorTest(t *testing.T) {
	c, _, tunnels, _ := withTunnels(t)
	c.expect(t, "PUT", "/api/connectors/settings", `{"endpoint":"a.fr","version":1}`, 200, "")
	c.expect(t, "POST", "/api/connectors", `{"name":"x"}`, 201, "")
	var asked connector.Route
	tunnels.dial = func(r connector.Route) (net.Conn, error) {
		asked = r
		return nil, &tunnel.TargetError{Code: tunnel.CodeRefused}
	}
	body := `{"protocol":"tcp","targetHost":" jellyfin ","targetPort":8096}`
	if out := c.expect(t, "POST", "/api/connectors/1/test", body, 200, ""); out["code"] != tunnel.CodeRefused || asked != (connector.Route{ConnectorID: 1, Network: "tcp", Target: "jellyfin:8096"}) {
		t.Error(out, asked)
	}
	c.expect(t, "POST", "/api/connectors/1/test", `{"protocol":"x","targetHost":"{a}","targetPort":0}`, 422, "validation")
	admin := httptest.NewServer(c.h)
	defer admin.Close()
	tunnels.dial = func(connector.Route) (net.Conn, error) { return net.Dial("tcp", admin.Listener.Addr().String()) }
	if out := c.expect(t, "POST", "/api/connectors/1/test", body, 200, ""); out["code"] != "" {
		t.Error(out)
	}
	out := c.expect(t, "POST", "/api/streams", strings.Replace(streamBody("tcp", 20000, 0), `{`, `{"connectorId":1,`, 1), 422, "validation")
	if !strings.Contains(fmt.Sprint(out), "admin_target") {
		t.Error(out)
	}
}
