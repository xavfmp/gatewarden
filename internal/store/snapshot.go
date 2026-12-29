package store

import (
	"context"
	"database/sql"

	"gatewarden/internal/connector"
	"gatewarden/internal/host"
	"gatewarden/internal/stream"
)

// Snapshot est tout ce dont dépendent la configuration de Caddy et les tunnels.
type Snapshot struct {
	Hosts        []host.Host
	Streams      []stream.Stream
	Accounts     []DNSAccount
	Certificates []Certificate
	Allowed      []host.AllowedAddress // adresses jamais bannies
	// Connectors et ConnectorSettings règlent les tunnels, et non Caddy.
	Connectors        []connector.Connector
	ConnectorSettings connector.Settings
}

// Snapshot lit l'état enregistré, d'un seul tenant : la transaction de lecture ne
// voit aucun changement en cours de route, et n'en bloque aucun.
func (s *Store) Snapshot(ctx context.Context) (Snapshot, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Snapshot{}, err
	}
	defer tx.Rollback() // rien à valider
	return querySnapshot(ctx, tx)
}

// SnapshotIn est Snapshot à l'intérieur d'une transaction : il voit ses écritures.
func SnapshotIn(ctx context.Context, tx *sql.Tx) (Snapshot, error) {
	return querySnapshot(ctx, tx)
}

// querySnapshot lit chaque table.
func querySnapshot(ctx context.Context, q querier) (out Snapshot, err error) {
	if out.Hosts, err = queryHosts(ctx, q, 0); err != nil {
		return out, err
	}
	if out.Streams, err = queryStreams(ctx, q); err != nil {
		return out, err
	}
	if out.Accounts, err = queryAccounts(ctx, q); err != nil {
		return out, err
	}
	if out.Certificates, err = queryCertificates(ctx, q); err != nil {
		return out, err
	}
	if out.Allowed, err = queryAllowed(ctx, q); err != nil {
		return out, err
	}
	if out.Connectors, err = queryConnectors(ctx, q); err != nil {
		return out, err
	}
	out.ConnectorSettings, err = queryConnectorSettings(ctx, q)
	return out, err
}
