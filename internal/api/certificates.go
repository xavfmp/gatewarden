package api

import (
	"net/http"
	"time"

	"gatewarden/internal/certs"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// CertErrors donne le dernier échec d'obtention d'un nom (certs.Collector).
type CertErrors interface {
	Error(domain string, internal bool) (message string, at time.Time, ok bool)
}

// expiryWarning est le préavis d'expiration des certificats de longue durée.
const expiryWarning = 14 * 24 * time.Hour

// États d'un certificat, traduits par les clés certState.* de l'interface.
const (
	stateValid    = "valid"
	stateExpiring = "expiring"
	stateExpired  = "expired"
	statePending  = "pending"
	stateFailed   = "failed"
)

// Certificate est l'état du certificat d'un nom.
type Certificate struct {
	Domain   string       `json:"domain"`
	HostID   int64        `json:"hostId"`
	Mode     host.TLSMode `json:"mode"`
	State    string       `json:"state"`    // voir les constantes state*
	NotAfter int64        `json:"notAfter"` // secondes Unix ; 0 sans certificat
	Issuer   string       `json:"issuer"`
	Error    string       `json:"error"`
}

// certState juge un certificat (nil s'il n'y en a pas) et le dernier échec
// (failedAt nul s'il n'y en a pas). Un échec antérieur au fichier est oublié.
func certState(cert *certs.Info, failedAt, now time.Time) string {
	failed := !failedAt.IsZero() && (cert == nil || failedAt.After(cert.Written))
	switch {
	case cert != nil && !now.Before(cert.NotAfter):
		return stateExpired
	case failed:
		return stateFailed
	case cert == nil:
		return statePending
	}
	// Les certificats courts (autorité interne : 12 h) ont un préavis
	// proportionnel, sinon ils seraient toujours « bientôt expirés ».
	warning := min(expiryWarning, cert.NotAfter.Sub(cert.NotBefore)/4)
	if cert.NotAfter.Sub(now) < warning {
		return stateExpiring
	}
	return stateValid
}

// Certificates juge le certificat de chaque nom servi en HTTPS par les hôtes de state.
// dir est le dossier « certificates » de Caddy ; failures, facultatif, ses échecs, dont
// le message peut citer un secret.
func Certificates(state store.Snapshot, dir string, failures CertErrors, now time.Time) ([]Certificate, error) {
	imported := map[int64]certs.Parsed{}
	for _, c := range state.Certificates {
		var err error
		if imported[c.ID], err = certs.Describe(c.CertPEM); err != nil {
			return nil, err
		}
	}
	out := []Certificate{}
	for _, h := range state.Hosts {
		if !h.Enabled || h.TLS == host.TLSNone {
			continue
		}
		for _, domain := range h.Domains {
			c := Certificate{Domain: domain, HostID: h.ID, Mode: h.TLS}
			if h.CertificateID != nil {
				p := imported[*h.CertificateID]
				c.State, c.NotAfter, c.Issuer = customState(p, now), p.NotAfter.Unix(), p.Issuer
				out = append(out, c)
				continue
			}
			var info *certs.Info
			if i, ok := certs.Read(dir, domain, h.TLS == host.TLSInternal); ok {
				info, c.NotAfter, c.Issuer = &i, i.NotAfter.Unix(), i.Issuer
			}
			var message string
			var at time.Time
			if failures != nil {
				if m, when, ok := failures.Error(domain, h.TLS == host.TLSInternal); ok {
					message, at = m, when
				}
			}
			if c.State = certState(info, at, now); c.State == stateFailed {
				c.Error = message
			}
			out = append(out, c)
		}
	}
	return out, nil
}

// certificates liste les certificats des noms servis en HTTPS.
func (rt *router) certificates(w http.ResponseWriter, r *http.Request, _ store.Session) {
	state, err := rt.service.store.Snapshot(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	out, err := Certificates(state, rt.config.CertDir, rt.config.CertErrors, rt.config.Now())
	if err != nil {
		internalError(w, err)
		return
	}
	for i := range out {
		out[i].Error = rt.service.Secrets.Redact(out[i].Error)
	}
	writeJSON(w, http.StatusOK, out)
}
