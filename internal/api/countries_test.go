package api

import (
	"errors"
	"testing"

	"gatewarden/internal/geoip"
)

// fakeCountries est une mise à jour des pays sans réseau.
type fakeCountries struct {
	state geoip.State
	err   error
}

func (f *fakeCountries) State() geoip.State { return f.state }

func (f *fakeCountries) SetEnabled(enabled bool) error {
	if f.err == nil {
		f.state.Enabled = enabled
	}
	return f.err
}

// TestCountryUpdateAPI : réservée aux administrateurs, inscrite au journal seulement si
// elle est enregistrée.
func TestCountryUpdateAPI(t *testing.T) {
	s, _ := newService(t)
	updates := &fakeCountries{state: geoip.State{Month: "2026-12"}}
	c := &client{remote: "192.168.1.2:4000", h: NewRouter(s, RouterConfig{SetupToken: "jeton", Countries: updates})}
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	if status, _ := c.do(t, "PUT", "/api/countries/update", `{"enabled":true}`); status < 400 || updates.state.Enabled {
		t.Fatal(status)
	}
	c.expect(t, "POST", "/api/login", loginBody, 200, "")
	c.expect(t, "GET", "/api/me", "", 200, "")
	if out := c.expect(t, "GET", "/api/countries/update", "", 200, ""); out["enabled"] != false || out["month"] != "2026-12" {
		t.Error(out)
	}
	if out := c.expect(t, "PUT", "/api/countries/update", `{"enabled":true}`, 200, ""); out["enabled"] != true {
		t.Error(out)
	}
	if entries, err := s.store.ListAudit(t.Context(), 1); err != nil || entries[0].Action != "logs.countries" || entries[0].Detail != "enabled: true" {
		t.Error(entries, err)
	}
	updates.err = errors.New("disque plein")
	c.expect(t, "PUT", "/api/countries/update", `{"enabled":false}`, 500, "internal")
	if entries, err := s.store.ListAudit(t.Context(), 1); err != nil || entries[0].Detail != "enabled: true" {
		t.Error(entries, err)
	}
}
