package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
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
		       h.kind, h.redirect_url, h.redirect_code, h.keep_path, h.certificate_id, h.waf, h.waf_body_mib, h.waf_file_mib,
		       h.waf_methods, h.waf_binary, h.waf_exclusions, h.waf_paths, h.crowdsec, h.crowdsec_paths,
		       h.access, h.access_groups, h.access_members, h.access_passkey, h.access_paths, h.log, h.connector_id,
		       h.page_title, h.page_message, h.page_html, d.domain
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
		var domain, exclusions, wafPaths, quietPaths, groups, members, paths string
		if err := rows.Scan(&h.ID, &h.Scheme, &h.TargetHost, &h.TargetPort, &h.TLS, &h.ForceHTTPS, &h.HSTS,
			&h.HTTP3, &h.SkipTargetVerify, &h.Enabled, &h.Version, &h.DNSAccountID,
			&h.Kind, &h.RedirectURL, &h.RedirectCode, &h.KeepPath, &h.CertificateID, &h.WAF, &h.WAFBodyMiB, &h.WAFFileMiB,
			&h.WAFMethods, &h.WAFBinary, &exclusions, &wafPaths, &h.CrowdSec, &quietPaths,
			&h.Access, &groups, &members, &h.AccessPasskey, &paths, &h.Log, &h.ConnectorID,
			&h.Title, &h.Message, &h.HTML, &domain); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(exclusions), &h.WAFExclusions); err != nil {
			return nil, fmt.Errorf("hôte %d, exceptions du WAF : %w", h.ID, err)
		}
		for _, list := range []struct {
			text string
			into any
		}{{groups, &h.AccessGroups}, {members, &h.AccessMembers}, {paths, &h.AccessPaths}, {wafPaths, &h.WAFPaths}, {quietPaths, &h.CrowdSecPaths}} {
			if err := json.Unmarshal([]byte(list.text), list.into); err != nil {
				return nil, fmt.Errorf("hôte %d, règle d'accès ou chemins : %w", h.ID, err)
			}
		}
		if n := len(hosts); n == 0 || hosts[n-1].ID != h.ID {
			hosts = append(hosts, h)
		}
		hosts[len(hosts)-1].Domains = append(hosts[len(hosts)-1].Domains, domain)
	}
	return hosts, rows.Err()
}

// listJSON renvoie list telle qu'enregistrée.
func listJSON[T any](list []T) string {
	data, _ := json.Marshal(append([]T{}, list...)) // jamais « null »
	return string(data)
}

// accessMode renvoie la règle d'accès de h, telle qu'enregistrée.
func accessMode(h *host.Host) host.AccessMode { return cmp.Or(h.Access, host.AccessPublic) }

// logLevel renvoie le niveau de journalisation de h, tel qu'enregistré.
func logLevel(h *host.Host) host.LogLevel { return cmp.Or(h.Log, host.LogFull) }

// CreateHost enregistre h et remplit son ID et sa version.
func CreateHost(tx *sql.Tx, h *host.Host) error {
	if err := checkAccount(tx, h.DNSAccountID); err != nil {
		return err
	}
	if err := checkCertificate(tx, h.CertificateID); err != nil {
		return err
	}
	if err := checkConnector(tx, h.ConnectorID); err != nil {
		return err
	}
	res, err := tx.Exec(`
		INSERT INTO hosts (scheme, target_host, target_port, tls, force_https, hsts, http3, skip_target_verify, enabled, dns_account_id,
		                   kind, redirect_url, redirect_code, keep_path, certificate_id,
		                   waf, waf_body_mib, waf_file_mib, waf_methods, waf_binary, waf_exclusions, waf_paths, crowdsec, crowdsec_paths,
		                   access, access_groups, access_members, access_passkey, access_paths, log, connector_id,
		                   page_title, page_message, page_html)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		h.Scheme, h.TargetHost, h.TargetPort, h.TLS, h.ForceHTTPS, h.HSTS, h.HTTP3, h.SkipTargetVerify, h.Enabled, h.DNSAccountID,
		h.Kind, h.RedirectURL, h.RedirectCode, h.KeepPath, h.CertificateID,
		h.WAF, h.WAFBodyMiB, h.WAFFileMiB, h.WAFMethods, h.WAFBinary, listJSON(h.WAFExclusions), listJSON(h.WAFPaths), h.CrowdSec, listJSON(h.CrowdSecPaths),
		accessMode(h), listJSON(h.AccessGroups), listJSON(h.AccessMembers), h.AccessPasskey, listJSON(h.AccessPaths), logLevel(h), h.ConnectorID,
		h.Title, h.Message, h.HTML)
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
	if err := checkCertificate(tx, h.CertificateID); err != nil {
		return err
	}
	if err := checkConnector(tx, h.ConnectorID); err != nil {
		return err
	}
	res, err := tx.Exec(`
		UPDATE hosts SET scheme=?, target_host=?, target_port=?, tls=?, force_https=?, hsts=?,
		       http3=?, skip_target_verify=?, enabled=?, dns_account_id=?,
		       kind=?, redirect_url=?, redirect_code=?, keep_path=?, certificate_id=?,
		       waf=?, waf_body_mib=?, waf_file_mib=?, waf_methods=?, waf_binary=?, waf_exclusions=?, waf_paths=?, crowdsec=?, crowdsec_paths=?,
		       access=?, access_groups=?, access_members=?, access_passkey=?, access_paths=?, log=?, connector_id=?,
		       page_title=?, page_message=?, page_html=?, version=version+1
		WHERE id=? AND version=?`,
		h.Scheme, h.TargetHost, h.TargetPort, h.TLS, h.ForceHTTPS, h.HSTS, h.HTTP3, h.SkipTargetVerify, h.Enabled, h.DNSAccountID,
		h.Kind, h.RedirectURL, h.RedirectCode, h.KeepPath, h.CertificateID,
		h.WAF, h.WAFBodyMiB, h.WAFFileMiB, h.WAFMethods, h.WAFBinary, listJSON(h.WAFExclusions), listJSON(h.WAFPaths), h.CrowdSec, listJSON(h.CrowdSecPaths),
		accessMode(h), listJSON(h.AccessGroups), listJSON(h.AccessMembers), h.AccessPasskey, listJSON(h.AccessPaths), logLevel(h), h.ConnectorID,
		h.Title, h.Message, h.HTML, h.ID, h.Version)
	if err != nil {
		return err
	}
	if err := versioned(tx, res, "hosts", h.ID); err != nil {
		return err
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
	return versioned(tx, res, "hosts", id)
}
