package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"gatewarden/internal/connector"
)

// Erreurs des connecteurs.
var (
	ErrNoConnector       = errors.New("connecteur inconnu")
	ErrTooManyConnectors = errors.New("plus d'adresse pour un connecteur")
)

// ConnectorInUse : des sites ou des streams passent encore par le connecteur.
type ConnectorInUse struct{ Users []string }

// Error nomme ce qui l'emploie.
func (e *ConnectorInUse) Error() string {
	return "connecteur employé par : " + strings.Join(e.Users, ", ")
}

// ListConnectors renvoie les connecteurs, par identifiant.
func (s *Store) ListConnectors(ctx context.Context) ([]connector.Connector, error) {
	return queryConnectors(ctx, s.db)
}

// ConnectorIn renvoie le connecteur id vu par la transaction, ou ErrNotFound.
func ConnectorIn(ctx context.Context, tx *sql.Tx, id int64) (connector.Connector, error) {
	all, err := queryConnectors(ctx, tx)
	if err != nil {
		return connector.Connector{}, err
	}
	for _, c := range all {
		if c.ID == id {
			return c, nil
		}
	}
	return connector.Connector{}, ErrNotFound
}

// queryConnectors lit les connecteurs.
func queryConnectors(ctx context.Context, q querier) ([]connector.Connector, error) {
	rows, err := q.QueryContext(ctx, "SELECT id, name, address, public_key, shared_key, enabled, version FROM connectors ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []connector.Connector{}
	for rows.Next() {
		var c connector.Connector
		var address, public, shared string
		if err := rows.Scan(&c.ID, &c.Name, &address, &public, &shared, &c.Enabled, &c.Version); err != nil {
			return nil, err
		}
		var errs [3]error
		c.Address, errs[0] = netip.ParseAddr(address)
		c.Public, errs[1] = connector.DecodeKey(public)
		c.Shared, errs[2] = connector.DecodeKey(shared)
		if err := errors.Join(errs[:]...); err != nil {
			return nil, fmt.Errorf("connecteur %d : %w", c.ID, err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ConnectorSettings renvoie le bout de Gatewarden.
func (s *Store) ConnectorSettings(ctx context.Context) (connector.Settings, error) {
	return queryConnectorSettings(ctx, s.db)
}

// ConnectorSettingsIn est ConnectorSettings à l'intérieur d'une transaction.
func ConnectorSettingsIn(ctx context.Context, tx *sql.Tx) (connector.Settings, error) {
	return queryConnectorSettings(ctx, tx)
}

// queryConnectorSettings lit la seule ligne de réglages.
func queryConnectorSettings(ctx context.Context, q querier) (out connector.Settings, err error) {
	rows, err := q.QueryContext(ctx, "SELECT private_key, endpoint, version FROM connector_settings")
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var private string
		if err := rows.Scan(&private, &out.Endpoint, &out.Version); err != nil {
			return out, err
		}
		if private != "" {
			if out.Private, err = connector.DecodeKey(private); err != nil {
				return out, fmt.Errorf("clé de Gatewarden : %w", err)
			}
		}
	}
	return out, rows.Err()
}

// SaveConnectorEndpoint remplace l'adresse publique, si version est la version
// enregistrée.
func SaveConnectorEndpoint(tx *sql.Tx, endpoint string, version int) error {
	res, err := tx.Exec("UPDATE connector_settings SET endpoint=?, version=version+1 WHERE version=?", endpoint, version)
	if err != nil {
		return err
	}
	return versioned(tx, res, "connector_settings", 1)
}

// CreateConnector enregistre c, lui donne une adresse libre, et remplit son ID et
// sa version. La clé de Gatewarden est créée au premier.
func CreateConnector(ctx context.Context, tx *sql.Tx, c *connector.Connector) error {
	all, err := queryConnectors(ctx, tx)
	if err != nil {
		return err
	}
	var used []netip.Addr
	for _, x := range all {
		used = append(used, x.Address)
	}
	var ok bool
	if c.Address, ok = connector.FreeAddress(used); !ok {
		return ErrTooManyConnectors
	}
	if _, err := tx.Exec("UPDATE connector_settings SET private_key=? WHERE private_key=''", connector.NewPrivateKey().Encode()); err != nil {
		return err
	}
	res, err := tx.Exec("INSERT INTO connectors (name, address, public_key, shared_key, enabled) VALUES (?,?,?,?,?)",
		c.Name, c.Address.String(), c.Public.Encode(), c.Shared.Encode(), c.Enabled)
	if err != nil {
		return connectorNameError(err)
	}
	c.Version = 1
	c.ID, err = res.LastInsertId()
	return err
}

// UpdateConnector remplace le nom, l'état et les clés du connecteur c.ID si
// c.Version est la version enregistrée. Son adresse ne change pas.
func UpdateConnector(tx *sql.Tx, c *connector.Connector) error {
	res, err := tx.Exec("UPDATE connectors SET name=?, public_key=?, shared_key=?, enabled=?, version=version+1 WHERE id=? AND version=?",
		c.Name, c.Public.Encode(), c.Shared.Encode(), c.Enabled, c.ID, c.Version)
	if err != nil {
		return connectorNameError(err)
	}
	if err := versioned(tx, res, "connectors", c.ID); err != nil {
		return err
	}
	c.Version++
	return nil
}

// DeleteConnector supprime un connecteur que rien n'emploie, si version est la
// version courante.
func DeleteConnector(ctx context.Context, tx *sql.Tx, id int64, version int) error {
	hosts, err := queryHosts(ctx, tx, 0)
	if err != nil {
		return err
	}
	streams, err := queryStreams(ctx, tx)
	if err != nil {
		return err
	}
	var users []string
	for _, h := range hosts {
		if h.ConnectorID != nil && *h.ConnectorID == id {
			users = append(users, h.Domains[0])
		}
	}
	for _, x := range streams {
		if x.ConnectorID != nil && *x.ConnectorID == id {
			users = append(users, x.Name)
		}
	}
	if users != nil {
		return &ConnectorInUse{Users: users}
	}
	res, err := tx.Exec("DELETE FROM connectors WHERE id=? AND version=?", id, version)
	if err != nil {
		return err
	}
	return versioned(tx, res, "connectors", id)
}

// connectorNameError traduit un nom déjà pris ; l'adresse, choisie libre dans la
// même transaction, ne peut pas être en conflit.
func connectorNameError(err error) error {
	if strings.Contains(err.Error(), "UNIQUE constraint failed: connectors.name") {
		return ErrNameTaken
	}
	return err
}

// checkConnector vérifie que le connecteur désigné par un site ou un stream existe.
func checkConnector(tx *sql.Tx, id *int64) error {
	if id == nil {
		return nil
	}
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM connectors WHERE id=?", *id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrNoConnector
	}
	return nil
}
