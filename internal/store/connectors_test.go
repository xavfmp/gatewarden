package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"gatewarden/internal/connector"
	"gatewarden/internal/stream"
)

// newConnector est un connecteur prêt à enregistrer.
func newConnector(name string) *connector.Connector {
	return &connector.Connector{Name: name, Enabled: true, Public: connector.NewPrivateKey().Public(), Shared: connector.NewSharedKey()}
}

// TestConnectors : création, clé de Gatewarden stable, renouvellement, conflit,
// suppression refusée tant qu'un site ou un stream en dépend.
func TestConnectors(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	if got, err := s.ConnectorSettings(t.Context()); err != nil || got != (connector.Settings{Version: 1}) {
		t.Fatal(got, err)
	}
	a, b := newConnector("a"), newConnector("b")
	for _, c := range []*connector.Connector{a, b} {
		if err := write(s, func(tx *sql.Tx) error { return CreateConnector(t.Context(), tx, c) }); err != nil {
			t.Fatal(err)
		}
	}
	settings, _ := s.ConnectorSettings(t.Context())
	if settings.Private == (connector.Key{}) || a.Address == b.Address || a.ID == b.ID || a.Version != 1 {
		t.Fatal(a, b)
	}
	if err := write(s, func(tx *sql.Tx) error { return CreateConnector(t.Context(), tx, newConnector("a")) }); !errors.Is(err, ErrNameTaken) {
		t.Error(err)
	}
	a.Shared, a.Enabled = connector.NewSharedKey(), false
	if err := write(s, func(tx *sql.Tx) error { return UpdateConnector(tx, a) }); err != nil {
		t.Fatal(err)
	}
	if all, err := s.ListConnectors(t.Context()); err != nil || !reflect.DeepEqual(all, []connector.Connector{*a, *b}) {
		t.Fatal(all, err)
	}
	stale := *a
	stale.Version--
	if err := write(s, func(tx *sql.Tx) error { return UpdateConnector(tx, &stale) }); !errors.Is(err, ErrStale) {
		t.Error(err)
	}

	h := sample("a.fr", "www.a.fr")
	h.ConnectorID = &a.ID
	x := &stream.Stream{Name: "jeu", Protocol: "udp", ListenPort: 5, TargetHost: "jeu", TargetPort: 6, ConnectorID: &a.ID}
	if err := write(s, func(tx *sql.Tx) error { return errors.Join(CreateHost(tx, h), CreateStream(tx, x)) }); err != nil {
		t.Fatal(err)
	}
	state, err := s.Snapshot(t.Context())
	if err != nil || *state.Hosts[0].ConnectorID != a.ID || *state.Streams[0].ConnectorID != a.ID || len(state.Connectors) != 2 || state.ConnectorSettings != settings {
		t.Fatalf("%+v %v", state, err)
	}
	var used *ConnectorInUse
	err = write(s, func(tx *sql.Tx) error { return DeleteConnector(t.Context(), tx, a.ID, a.Version) })
	if !errors.As(err, &used) || !reflect.DeepEqual(used.Users, []string{"a.fr", "jeu"}) {
		t.Fatal(err)
	}
	missing := int64(99)
	h.ConnectorID, x.ConnectorID = &missing, &missing
	for _, fn := range []func(*sql.Tx) error{func(tx *sql.Tx) error { return UpdateHost(tx, h) }, func(tx *sql.Tx) error { return UpdateStream(tx, x) }} {
		if err := write(s, fn); !errors.Is(err, ErrNoConnector) {
			t.Error(err)
		}
	}
	h.ConnectorID, x.ConnectorID = nil, nil
	if err := write(s, func(tx *sql.Tx) error {
		return errors.Join(UpdateHost(tx, h), UpdateStream(tx, x), DeleteConnector(t.Context(), tx, a.ID, a.Version))
	}); err != nil {
		t.Fatal(err)
	}
	// L'adresse libérée ressert ; la clé de Gatewarden, elle, reste.
	c := newConnector("c")
	if err := write(s, func(tx *sql.Tx) error { return CreateConnector(t.Context(), tx, c) }); err != nil || c.Address != a.Address {
		t.Error(err, c.Address)
	}
	if err := write(s, func(tx *sql.Tx) error { return SaveConnectorEndpoint(tx, "a.fr:1", 1) }); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ConnectorSettings(t.Context()); got != (connector.Settings{Private: settings.Private, Endpoint: "a.fr:1", Version: 2}) {
		t.Error(got)
	}
	if err := write(s, func(tx *sql.Tx) error { return SaveConnectorEndpoint(tx, "b.fr:1", 1) }); !errors.Is(err, ErrStale) {
		t.Error(err)
	}
}

// TestMigrateConnectors : les hôtes et streams d'une base 0.4.0 (version 8) restent
// sur le réseau de Gatewarden, et rien d'autre ne change.
func TestMigrateConnectors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	openVersion(t, path, 8, oldHost+`UPDATE hosts SET waf='block', log='stats';
		INSERT INTO streams (name, protocol, listen_port, target_host, target_port, enabled) VALUES ('s','tcp',5,'x',6,1);`)
	s := open(t, path)
	state, err := s.Snapshot(t.Context())
	if err != nil || len(state.Hosts) != 1 || len(state.Streams) != 1 || len(state.Connectors) != 0 {
		t.Fatal(state, err)
	}
	if h := state.Hosts[0]; h.ConnectorID != nil || h.WAF != "block" || h.Log != "stats" || h.Version != 1 || state.Streams[0].ConnectorID != nil {
		t.Fatalf("%+v", state)
	}
	if _, err := os.Stat(path + ".v8.bak"); err != nil {
		t.Fatal(err)
	}
}
