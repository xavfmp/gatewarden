package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"gatewarden/internal/settings"
	"gatewarden/internal/stream"
)

// streamBody est la saisie d'un stream actif. Sa cible, fermée, refuse aussitôt la
// sonde qui cherche l'interface.
func streamBody(protocol string, port, version int) string {
	return fmt.Sprintf(`{"name":"Base","protocol":%q,"listenPort":%d,"targetHost":"127.0.0.1","targetPort":5432,"enabled":true,"version":%d}`, protocol, port, version)
}

// TestStreamsAPI : cycle de vie, doublon, version périmée, journal, et refus de
// Caddy sans effet.
func TestStreamsAPI(t *testing.T) {
	c, f, _, _ := signedIn(t)
	if got := strings.TrimSpace(c.list(t, "/api/streams")); got != `{"ports":{"first":20000,"last":20009},"streams":[]}` {
		t.Fatal(got)
	}
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, "")
	out := c.expect(t, "POST", "/api/streams", streamBody("tcp", 20000, 0), 201, "")
	if out["id"] != float64(1) || out["version"] != float64(1) || !strings.Contains(f.last(), `"tcp-20000"`) || !strings.Contains(f.last(), `"a.fr"`) {
		t.Fatal(out, f.last())
	}
	c.expect(t, "POST", "/api/streams", streamBody("tcp", 20000, 0), 409, "port_taken")
	c.expect(t, "POST", "/api/streams", streamBody("udp", 20000, 0), 201, "")
	c.expect(t, "PUT", "/api/streams/2", streamBody("tcp", 20000, 1), 409, "port_taken")
	c.expect(t, "PUT", "/api/streams/1", streamBody("tcp", 20001, 1), 200, "")
	c.expect(t, "PUT", "/api/streams/1", streamBody("tcp", 20002, 1), 409, "stale")
	c.expect(t, "PUT", "/api/streams/9", streamBody("tcp", 20003, 1), 404, "not_found")
	out = c.expect(t, "POST", "/api/streams", streamBody("tcp", 30000, 0), 422, "validation")
	if !strings.Contains(fmt.Sprint(out["fields"]), "port_not_open") {
		t.Fatal(out)
	}
	// Un changement d'hôte garde les streams.
	c.expect(t, "DELETE", "/api/hosts/1?version=1", "", 200, "")
	if !strings.Contains(f.last(), `"tcp-20001"`) || !strings.Contains(f.last(), `"udp-20000"`) {
		t.Fatal(f.last())
	}
	f.reject = "port occupé"
	c.expect(t, "POST", "/api/streams", streamBody("tcp", 20005, 0), 422, "config_rejected")
	c.expect(t, "DELETE", "/api/streams/1?version=2", "", 422, "config_rejected")
	if got := c.list(t, "/api/streams"); strings.Contains(got, "20005") || !strings.Contains(got, "20001") {
		t.Fatal(got)
	}
	f.reject = ""
	c.expect(t, "DELETE", "/api/streams/1?version=1", "", 409, "stale")
	c.expect(t, "DELETE", "/api/streams/1?version=2", "", 200, "")
	if strings.Contains(f.last(), "tcp-20001") {
		t.Fatal(f.last())
	}
	c.expect(t, "DELETE", "/api/streams/1?version=2", "", 404, "not_found")
	audit := c.list(t, "/api/audit")
	for _, want := range []string{`"action":"stream.create"`, `"action":"stream.update"`, `"action":"stream.delete"`, `"object":"Base"`, "listenPort: 20000 → 20001", "tcp 20000 → 127.0.0.1:5432"} {
		if !strings.Contains(audit, want) {
			t.Errorf("%s absent : %s", want, audit)
		}
	}
}

// TestStreamsDisabled : sans plage ouverte, rien ne s'ajoute, mais un stream
// enregistré reste servi et peut être désactivé ou supprimé.
func TestStreamsDisabled(t *testing.T) {
	c, f, s, _ := signedIn(t)
	c.expect(t, "POST", "/api/streams", streamBody("tcp", 20000, 0), 201, "")
	c.h = NewRouter(s, RouterConfig{StreamPorts: settings.PortRange{}, AdminPort: 81, Now: nil})
	c.expect(t, "POST", "/api/login", loginBody, 200, "") // horloge réelle
	if got := c.list(t, "/api/streams"); !strings.Contains(got, `"ports":null`) || !strings.Contains(got, `"listenPort":20000`) {
		t.Fatal(got)
	}
	c.expect(t, "POST", "/api/streams", streamBody("tcp", 20001, 0), 409, "streams_disabled")
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, "")
	if !strings.Contains(f.last(), "tcp-20000") {
		t.Fatal(f.last())
	}
	c.expect(t, "PUT", "/api/streams/1", streamBody("tcp", 20000, 1), 422, "validation")
	off := strings.Replace(streamBody("tcp", 20000, 1), `"enabled":true`, `"enabled":false`, 1)
	c.expect(t, "PUT", "/api/streams/1", off, 200, "")
	if strings.Contains(f.last(), "tcp-20000") {
		t.Fatal(f.last())
	}
	c.expect(t, "DELETE", "/api/streams/1?version=2", "", 200, "")
}

// TestStreamToAdminRefused : un stream ne porte aucun en-tête de proxy, donc rien
// ne le distinguerait d'un accès direct à l'interface. Il ne peut pas la viser.
func TestStreamToAdminRefused(t *testing.T) {
	c, _, s, _ := signedIn(t)
	to := func(target, protocol string, port int) string {
		return fmt.Sprintf(`{"name":"x","protocol":%q,"listenPort":20000,"targetHost":%q,"targetPort":%d,"enabled":true}`, protocol, target, port)
	}
	self := []string{"127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "localhost"}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ip, _, err := net.ParseCIDR(a.String()); err == nil && !ip.IsLinkLocalUnicast() {
			self = append(self, ip.String())
		}
	}
	for _, target := range self {
		out := c.expect(t, "POST", "/api/streams", to(target, "tcp", 81), 422, "validation")
		if !strings.Contains(fmt.Sprint(out["fields"]), "admin_target") {
			t.Errorf("%s : %v", target, out)
		}
	}
	c.expect(t, "POST", "/api/streams", to("127.0.0.1", "udp", 81), 201, "")
	c.expect(t, "POST", "/api/streams", to("192.0.2.9", "tcp", 81), 201, "")
	// Accès par proxy accepté : l'administrateur a choisi d'exposer l'interface.
	c.h = NewRouter(s, RouterConfig{StreamPorts: settings.PortRange{First: 20001, Last: 20001}, AdminPort: 81, AllowProxied: true})
	c.expect(t, "POST", "/api/login", loginBody, 200, "")
	c.expect(t, "POST", "/api/streams", strings.Replace(to("127.0.0.1", "tcp", 81), "20000", "20001", 1), 201, "")
}

// TestStreamsNeedAuth : rien n'est accessible sans session.
func TestStreamsNeedAuth(t *testing.T) {
	c, _, _, _ := server(t)
	for _, r := range [][2]string{{http.MethodGet, "/api/streams"}, {http.MethodPost, "/api/streams"},
		{http.MethodPut, "/api/streams/1"}, {http.MethodDelete, "/api/streams/1"}} {
		c.expect(t, r[0], r[1], "{}", 401, "unauthorized")
	}
}

// TestStreamToPublishedAdminRefused : l'interface se reconnaît aussi à une autre
// adresse ou à un autre port, ceux que Docker publie par exemple.
func TestStreamToPublishedAdminRefused(t *testing.T) {
	c, _, _, _ := signedIn(t)
	published := httptest.NewServer(c.h) // port quelconque, différent de 81
	defer published.Close()
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	body := func(s *httptest.Server) string {
		_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
		return fmt.Sprintf(`{"name":"x","protocol":"tcp","listenPort":20000,"targetHost":"127.0.0.1","targetPort":%s,"enabled":true}`, port)
	}
	if got := code(c.expect(t, "POST", "/api/streams", body(published), 422, "validation")); got != "targetHost:admin_target" {
		t.Fatal(got)
	}
	c.expect(t, "POST", "/api/streams", body(other), 201, "")
}

// TestAdminStreamCanBeDisabled : un stream vers l'interface, créé quand c'était
// permis, peut toujours être désactivé.
func TestAdminStreamCanBeDisabled(t *testing.T) {
	c, _, s, _ := signedIn(t)
	ports := settings.PortRange{First: 20000, Last: 20000}
	body := `{"name":"x","protocol":"tcp","listenPort":20000,"targetHost":"127.0.0.1","targetPort":81,"enabled":%t,"version":1}`
	c.h = NewRouter(s, RouterConfig{StreamPorts: ports, AdminPort: 81, AllowProxied: true})
	c.expect(t, "POST", "/api/login", loginBody, 200, "")
	c.expect(t, "POST", "/api/streams", fmt.Sprintf(body, true), 201, "")
	c.h = NewRouter(s, RouterConfig{StreamPorts: ports, AdminPort: 81})
	c.expect(t, "PUT", "/api/streams/1", fmt.Sprintf(body, true), 422, "validation")
	c.expect(t, "PUT", "/api/streams/1", fmt.Sprintf(body, false), 200, "")
}

// TestUnresolvedAdminPortTarget : vers le port de l'interface, une panne de DNS ne
// vaut pas accord ; un nom qui n'existe pas ne mène nulle part.
func TestUnresolvedAdminPortTarget(t *testing.T) {
	x := stream.Stream{Protocol: "tcp", TargetHost: "nom", TargetPort: 81, Enabled: true}
	for want, failure := range map[string]*net.DNSError{
		"target_unverified": {IsTimeout: true}, "": {IsNotFound: true},
	} {
		rt := &router{config: RouterConfig{AdminPort: 81}, lookup: func(context.Context, string, string) ([]netip.Addr, error) { return nil, failure }}
		if got := rt.staticTarget(t.Context(), x); got != want {
			t.Errorf("%q, attendu %q", got, want)
		}
	}
}
