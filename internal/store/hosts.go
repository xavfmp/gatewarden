package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"gatewarden/internal/host"
)

// Erreurs que l'appelant sait expliquer à l'utilisateur.
var (
	ErrNotFound    = errors.New("introuvable")
	ErrDomainTaken = errors.New("domaine déjà utilisé")
	ErrStale       = errors.New("modifié entre-temps")
)

// querier est ce qu'ont en commun *sql.DB et *sql.Tx.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// ListHosts renvoie tous les hôtes, par identifiant.
func (s *Store) ListHosts(ctx context.Context) ([]host.Host, error) {
	return queryHosts(ctx, s.db, 0)
}

// HostsIn est ListHosts à l'intérieur d'une transaction : il voit ses écritures.
func HostsIn(ctx context.Context, tx *sql.Tx) ([]host.Host, error) {
	return queryHosts(ctx, tx, 0)
}

// HostIn est GetHost à l'intérieur d'une transaction.
func HostIn(ctx context.Context, tx *sql.Tx, id int64) (host.Host, error) {
	return queryHost(ctx, tx, id)
}

// GetHost renvoie l'hôte id, ou ErrNotFound.
func (s *Store) GetHost(ctx context.Context, id int64) (host.Host, error) {
	return queryHost(ctx, s.db, id)
}

// queryHost lit un seul hôte.
func queryHost(ctx context.Context, q querier, id int64) (host.Host, error) {
	hosts, err := queryHosts(ctx, q, id)
	if err != nil {
		return host.Host{}, err
	}
	if len(hosts) == 0 || id == 0 {
		return host.Host{}, ErrNotFound
	}
	return hosts[0], nil
}

// queryHosts lit les hôtes et leurs domaines ; id 0 les prend tous. Une seule
// requête, pour une vue cohérente.
func queryHosts(ctx context.Context, q querier, id int64) ([]host.Host, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT h.id, h.scheme, h.target_host, h.target_port, h.tls, h.force_https, h.hsts,
		       h.http3, h.skip_target_verify, h.enabled, h.version, h.dns_account_id,
		       h.kind, h.redirect_url, h.redirect_code, h.keep_path, d.domain
		FROM hosts h JOIN host_domains d ON d.host_id = h.id
		WHERE ?1 = 0 OR h.id = ?1
		ORDER BY h.id, d.position`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts := []host.Host{}
	for rows.Next() {
		var h host.Host
		var domain string
		if err := rows.Scan(&h.ID, &h.Scheme, &h.TargetHost, &h.TargetPort, &h.TLS, &h.ForceHTTPS, &h.HSTS,
			&h.HTTP3, &h.SkipTargetVerify, &h.Enabled, &h.Version, &h.DNSAccountID,
			&h.Kind, &h.RedirectURL, &h.RedirectCode, &h.KeepPath, &domain); err != nil {
			return nil, err
		}
		if n := len(hosts); n == 0 || hosts[n-1].ID != h.ID {
			hosts = append(hosts, h)
		}
		hosts[len(hosts)-1].Domains = append(hosts[len(hosts)-1].Domains, domain)
	}
	return hosts, rows.Err()
}

// CreateHost enregistre h et remplit son ID et sa version.
func CreateHost(tx *sql.Tx, h *host.Host) error {
	if err := checkAccount(tx, h.DNSAccountID); err != nil {
		return err
	}
	res, err := tx.Exec(`
		INSERT INTO hosts (scheme, target_host, target_port, tls, force_https, hsts, http3, skip_target_verify, enabled, dns_account_id,
		                   kind, redirect_url, redirect_code, keep_path)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		h.Scheme, h.TargetHost, h.TargetPort, h.TLS, h.ForceHTTPS, h.HSTS, h.HTTP3, h.SkipTargetVerify, h.Enabled, h.DNSAccountID,
		h.Kind, h.RedirectURL, h.RedirectCode, h.KeepPath)
	if err != nil {
		return err
	}
	if h.ID, err = res.LastInsertId(); err != nil {
		return err
	}
	h.Version = 1
	return insertDomains(tx, h)
}

// UpdateHost remplace l'hôte h.ID si h.Version est la version enregistrée, puis
// incrémente la version. Sinon ErrStale ou ErrNotFound.
func UpdateHost(tx *sql.Tx, h *host.Host) error {
	if err := checkAccount(tx, h.DNSAccountID); err != nil {
		return err
	}
	res, err := tx.Exec(`
		UPDATE hosts SET scheme=?, target_host=?, target_port=?, tls=?, force_https=?, hsts=?,
		       http3=?, skip_target_verify=?, enabled=?, dns_account_id=?,
		       kind=?, redirect_url=?, redirect_code=?, keep_path=?, version=version+1
		WHERE id=? AND version=?`,
		h.Scheme, h.TargetHost, h.TargetPort, h.TLS, h.ForceHTTPS, h.HSTS, h.HTTP3, h.SkipTargetVerify, h.Enabled, h.DNSAccountID,
		h.Kind, h.RedirectURL, h.RedirectCode, h.KeepPath, h.ID, h.Version)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		var exists int
		if err := tx.QueryRow("SELECT count(*) FROM hosts WHERE id=?", h.ID).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return ErrNotFound
		}
		return ErrStale
	}
	if _, err := tx.Exec("DELETE FROM host_domains WHERE host_id=?", h.ID); err != nil {
		return err
	}
	h.Version++
	return insertDomains(tx, h)
}

// insertDomains enregistre les noms de h, dans l'ordre saisi.
func insertDomains(tx *sql.Tx, h *host.Host) error {
	for i, d := range h.Domains {
		_, err := tx.Exec("INSERT INTO host_domains (domain, host_id, position) VALUES (?,?,?)", d, h.ID, i)
		if err != nil {
			// La clé primaire est le seul conflit possible ici.
			if strings.Contains(err.Error(), "UNIQUE constraint failed") {
				return fmt.Errorf("%w : %s", ErrDomainTaken, d)
			}
			return err
		}
	}
	return nil
}

// DeleteHost supprime l'hôte id et ses domaines, si version est la version
// courante : sinon quelqu'un l'a modifié depuis (ErrStale).
func DeleteHost(tx *sql.Tx, id int64, version int) error {
	res, err := tx.Exec("DELETE FROM hosts WHERE id=? AND version=?", id, version)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n > 0 {
		return nil
	}
	var exists int
	if err := tx.QueryRow("SELECT count(*) FROM hosts WHERE id=?", id).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		return ErrStale
	}
	return ErrNotFound
}
