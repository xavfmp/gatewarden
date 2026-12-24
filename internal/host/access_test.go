package host

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// protected renvoie un proxy valide réservé aux membres.
func protected() Host {
	h := valid()
	h.TLS, h.ForceHTTPS, h.Access = TLSInternal, true, AccessMembers
	return h
}

// portalHost renvoie un portail valide.
func portalHost() Host {
	return Host{Kind: KindPortal, Domains: []string{"auth.a.fr"}, TLS: TLSInternal, ForceHTTPS: true, Enabled: true}
}

// codes normalise h et renvoie ses erreurs, sous la forme « champ:code ».
func codes(h Host) []string {
	h.Normalize()
	out := []string{}
	for _, e := range h.Validate() {
		out = append(out, e.Field+":"+e.Code)
	}
	return out
}

// TestAccessDefaults : un hôte est public tant qu'on ne demande rien, et seul un
// proxy peut être réservé.
func TestAccessDefaults(t *testing.T) {
	h := valid()
	h.Normalize()
	if h.Protected() || !reflect.DeepEqual(h.Protection, DefaultProtection()) {
		t.Fatalf("%+v", h.Protection)
	}
	h = redirect("https://b.fr", false)
	h.Access, h.AccessGroups = AccessSelected, []string{"famille"}
	h.Normalize()
	if !reflect.DeepEqual(h.Protection, DefaultProtection()) {
		t.Fatalf("%+v", h.Protection)
	}
}

// TestValidateAccess : un site réservé passe par HTTPS, et ses réglages sont
// bornés.
func TestValidateAccess(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*Host)
		want   []string
	}{
		"membres":       {func(*Host) {}, nil},
		"mode inconnu":  {func(h *Host) { h.Access = "tous" }, []string{"access:invalid"}},
		"sans TLS":      {func(h *Host) { h.TLS, h.ForceHTTPS = TLSNone, false }, []string{"access:needs_tls"}},
		"HTTP permis":   {func(h *Host) { h.ForceHTTPS = false }, []string{"forceHttps:access_needs_https"}},
		"liste vide":    {func(h *Host) { h.Access = AccessSelected }, []string{"access:nobody"}},
		"un groupe":     {func(h *Host) { h.Access, h.AccessGroups = AccessSelected, []string{"famille"} }, nil},
		"un membre":     {func(h *Host) { h.Access, h.AccessMembers = AccessSelected, []int64{3} }, nil},
		"groupe refusé": {func(h *Host) { h.Access, h.AccessGroups = AccessSelected, []string{"a,b"} }, []string{"accessGroups:invalid"}},
		"membre refusé": {func(h *Host) { h.Access, h.AccessMembers = AccessSelected, []int64{0} }, []string{"accessMembers:invalid"}},
		"chemin":        {func(h *Host) { h.AccessPaths = []string{"/api/", "/hooks/github/"} }, nil},
		"trop":          {func(h *Host) { h.AccessPaths = manyPaths(21) }, []string{"accessPaths:too_many_choices"}},
		"trop de choix": {func(h *Host) { h.Access, h.AccessMembers = AccessSelected, manyIDs(101) }, []string{"accessMembers:too_many_choices"}},
	} {
		h := protected()
		c.change(&h)
		if got := codes(h); !slices.Equal(got, c.want) {
			t.Errorf("%s : %v", name, got)
		}
	}
}

// manyPaths renvoie n chemins différents.
func manyPaths(n int) (out []string) {
	for i := range n {
		out = append(out, "/"+strings.Repeat("a", i+1)+"/")
	}
	return out
}

// manyIDs renvoie les identifiants de 1 à n.
func manyIDs(n int) (out []int64) {
	for i := range n {
		out = append(out, int64(i+1))
	}
	return out
}

// TestExemptPathSyntax : un chemin exempté ne peut ni tout ouvrir, ni s'écrire de
// plusieurs façons.
func TestExemptPathSyntax(t *testing.T) {
	for _, p := range []string{"/", "", "api/", "/api", "/a/../", "/./", "/a%2fb/", "/a;b/", `/a\b/`, "//", "/a//b/", "/a?b/", "/a#/", "/{x}/", "/a b/", "/é/", "/*/", "/.gatewarden/"} {
		h := protected()
		h.AccessPaths = []string{p}
		if got := codes(h); !slices.Equal(got, []string{"accessPaths:invalid_path"}) {
			t.Errorf("%q : %v", p, got)
		}
	}
}

// TestNormalizeAccess : listes triées, sans doublon, et vidées quand elles n'ont
// pas de sens.
func TestNormalizeAccess(t *testing.T) {
	h := protected()
	h.Access, h.AccessGroups, h.AccessMembers = AccessSelected, []string{" b ", "a", "b"}, []int64{4, 2, 4}
	h.AccessPaths = []string{" /b/ ", "/a/", "/a/"}
	h.Normalize()
	if !slices.Equal(h.AccessGroups, []string{"a", "b"}) || !slices.Equal(h.AccessMembers, []int64{2, 4}) || !slices.Equal(h.AccessPaths, []string{"/a/", "/b/"}) {
		t.Fatalf("%+v", h.Protection)
	}
	h.Access = AccessMembers
	h.Normalize()
	if len(h.AccessGroups)+len(h.AccessMembers) != 0 || len(h.AccessPaths) != 2 {
		t.Fatalf("%+v", h.Protection)
	}
}

// TestValidatePortal : le portail a un seul nom, exact, servi en HTTPS.
func TestValidatePortal(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*Host)
		want   []string
	}{
		"valide":    {func(*Host) {}, nil},
		"deux noms": {func(h *Host) { h.Domains = append(h.Domains, "b.fr") }, []string{"domains:portal_one_domain"}},
		"joker":     {func(h *Host) { h.Domains = []string{"*.a.fr"} }, []string{"domains:portal_one_domain"}},
		"sans TLS":  {func(h *Host) { h.TLS, h.ForceHTTPS = TLSNone, false }, []string{"tls:needs_tls"}},
		"HTTP":      {func(h *Host) { h.ForceHTTPS = false }, []string{"forceHttps:access_needs_https"}},
	} {
		h := portalHost()
		c.change(&h)
		if got := codes(h); !slices.Equal(got, c.want) {
			t.Errorf("%s : %v", name, got)
		}
	}
	h := portalHost()
	h.CrowdSec, h.WAF = true, WAFBlock
	h.Normalize()
	if !h.CrowdSec || h.WAF != WAFOff {
		t.Fatalf("CrowdSec seul est permis : %+v", h.Security)
	}
}

// TestPortalErrors : un seul portail, et il reste tant qu'un site actif en dépend.
func TestPortalErrors(t *testing.T) {
	site, portal, second := protected(), portalHost(), portalHost()
	site.ID, portal.ID, second.ID = 1, 2, 3
	off := func(h Host) Host { h.Enabled = false; return h }
	public := valid()
	public.ID = 2
	for name, c := range map[string]struct {
		h    Host
		all  []Host
		want string
	}{
		"tout va bien":                {site, []Host{site, portal}, ""},
		"site sans portail":           {site, []Host{site}, "access:needs_portal"},
		"portail désactivé":           {site, []Host{site, off(portal)}, "access:needs_portal"},
		"site désactivé":              {off(site), []Host{off(site)}, ""},
		"deux portails":               {second, []Host{portal, second}, "kind:portal_exists"},
		"désactiver le portail":       {off(portal), []Host{site, off(portal)}, "enabled:portal_in_use"},
		"changer de variante":         {public, []Host{site, public}, "kind:portal_in_use"},
		"portail dont on se sert pas": {off(portal), []Host{off(site), off(portal)}, ""},
	} {
		got := ""
		for _, e := range PortalErrors(c.h, c.all) {
			got += e.Field + ":" + e.Code
		}
		if got != c.want {
			t.Errorf("%s : %q", name, got)
		}
	}
	if !PortalMissing([]Host{site}) || PortalMissing([]Host{site, portal}) || PortalMissing([]Host{off(site)}) {
		t.Error("PortalMissing")
	}
}

// TestDiffAccess : l'audit dit qui a gagné ou perdu l'accès.
func TestDiffAccess(t *testing.T) {
	a, b := protected(), protected()
	a.Normalize()
	b.Access, b.AccessGroups, b.AccessPasskey, b.AccessPaths = AccessSelected, []string{"famille"}, true, []string{"/api/"}
	b.Normalize()
	want := "access: members → selected; accessGroups: [] → [famille]; accessPasskey: false → true; accessPaths: [] → [/api/]"
	if got := Diff(a, b); got != want {
		t.Fatal(got)
	}
}
