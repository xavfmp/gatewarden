package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"gatewarden/internal/stream"
)

// ErrPortTaken : un autre stream écoute déjà ce port avec ce protocole.
var ErrPortTaken = errors.New("port déjà utilisé")

// ListStreams renvoie les streams, par identifiant.
func (s *Store) ListStreams(ctx context.Context) ([]stream.Stream, error) {
	return queryStreams(ctx, s.db)
}

// StreamIn renvoie le stream id vu par la transaction, ou ErrNotFound.
func StreamIn(ctx context.Context, tx *sql.Tx, id int64) (stream.Stream, error) {
	all, err := queryStreams(ctx, tx)
	if err != nil {
		return stream.Stream{}, err
	}
	for _, x := range all {
		if x.ID == id {
			return x, nil
		}
	}
	return stream.Stream{}, ErrNotFound
}

// queryStreams lit les streams.
func queryStreams(ctx context.Context, q querier) ([]stream.Stream, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, name, protocol, listen_port, target_host, target_port, enabled, connector_id, version FROM streams ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []stream.Stream{}
	for rows.Next() {
		var x stream.Stream
		if err := rows.Scan(&x.ID, &x.Name, &x.Protocol, &x.ListenPort, &x.TargetHost, &x.TargetPort, &x.Enabled, &x.ConnectorID, &x.Version); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// portError traduit un conflit d'unicité, seul possible sur cette table.
func portError(err error) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return ErrPortTaken
	}
	return err
}

// CreateStream enregistre x et remplit son ID et sa version.
func CreateStream(tx *sql.Tx, x *stream.Stream) error {
	if err := checkConnector(tx, x.ConnectorID); err != nil {
		return err
	}
	res, err := tx.Exec(`
		INSERT INTO streams (name, protocol, listen_port, target_host, target_port, enabled, connector_id) VALUES (?,?,?,?,?,?,?)`,
		x.Name, x.Protocol, x.ListenPort, x.TargetHost, x.TargetPort, x.Enabled, x.ConnectorID)
	if err != nil {
		return portError(err)
	}
	x.Version = 1
	x.ID, err = res.LastInsertId()
	return err
}

// UpdateStream remplace le stream x.ID si x.Version est la version enregistrée,
// puis incrémente la version. Sinon ErrStale ou ErrNotFound.
func UpdateStream(tx *sql.Tx, x *stream.Stream) error {
	if err := checkConnector(tx, x.ConnectorID); err != nil {
		return err
	}
	res, err := tx.Exec(`
		UPDATE streams SET name=?, protocol=?, listen_port=?, target_host=?, target_port=?, enabled=?, connector_id=?, version=version+1
		WHERE id=? AND version=?`,
		x.Name, x.Protocol, x.ListenPort, x.TargetHost, x.TargetPort, x.Enabled, x.ConnectorID, x.ID, x.Version)
	if err != nil {
		return portError(err)
	}
	if err := versioned(tx, res, "streams", x.ID); err != nil {
		return err
	}
	x.Version++
	return nil
}

// DeleteStream supprime le stream id si version est la version courante.
func DeleteStream(tx *sql.Tx, id int64, version int) error {
	res, err := tx.Exec("DELETE FROM streams WHERE id=? AND version=?", id, version)
	if err != nil {
		return err
	}
	return versioned(tx, res, "streams", id)
}

// versioned explique pourquoi une écriture conditionnée par la version n'a rien
// touché : ErrStale si la ligne existe encore, ErrNotFound sinon. table est une
// constante du programme.
func versioned(tx *sql.Tx, res sql.Result, table string, id int64) error {
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return err
	}
	var exists int
	if err := tx.QueryRow("SELECT count(*) FROM "+table+" WHERE id=?", id).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		return ErrStale
	}
	return ErrNotFound
}
