package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"gatewarden/internal/certs"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// customCertRoutes déclare les certificats importés.
func (rt *router) customCertRoutes() {
	rt.mux.HandleFunc("GET /api/certificates/custom", rt.requireUser(rt.listCustomCerts))
	rt.mux.HandleFunc("POST /api/certificates/custom", rt.requireUser(rt.createCustomCert))
	rt.mux.HandleFunc("PUT /api/certificates/custom/{id}", rt.requireUser(rt.updateCustomCert))
	rt.mux.HandleFunc("DELETE /api/certificates/custom/{id}", rt.requireUser(rt.deleteCustomCert))
}

// customCert est un certificat importé tel que l'API le montre : jamais la clé.
type customCert struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Names    []string `json:"names"`
	Issuer   string   `json:"issuer"`
	NotAfter int64    `json:"notAfter"` // secondes Unix
	State    string   `json:"state"`    // valid, expiring ou expired
	Hosts    []string `json:"hosts"`    // premier nom de chaque hôte qui l'utilise
}

// customView décrit c pour l'API.
func customView(c store.Certificate, hosts []host.Host, now time.Time) (customCert, error) {
	p, err := certs.Describe(c.CertPEM)
	if err != nil {
		return customCert{}, err
	}
	v := customCert{ID: c.ID, Name: c.Name, Names: p.Names, Issuer: p.Issuer, NotAfter: p.NotAfter.Unix(), State: customState(p, now), Hosts: []string{}}
	for _, h := range hosts {
		if h.CertificateID != nil && *h.CertificateID == c.ID {
			v.Hosts = append(v.Hosts, h.Domains[0])
		}
	}
	return v, nil
}

// customState juge un certificat importé : Gatewarden ne l'obtient pas, il ne
// peut être ni en attente ni en échec.
func customState(p certs.Parsed, now time.Time) string {
	return certState(&certs.Info{NotBefore: p.NotBefore, NotAfter: p.NotAfter}, time.Time{}, now)
}

// listCustomCerts renvoie les certificats importés, sans leur clé.
func (rt *router) listCustomCerts(w http.ResponseWriter, r *http.Request, _ store.Session) {
	state, err := rt.service.store.Snapshot(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	out := []customCert{}
	for _, c := range state.Certificates {
		v, err := customView(c, state.Hosts, rt.config.Now())
		if err != nil {
			internalError(w, err)
			return
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

// customCertInput est la saisie d'un certificat importé, au format PEM.
type customCertInput struct {
	Name        string `json:"name"`
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

// certFields donne le champ auquel se rapporte chaque code de certs.Parse.
var certFields = map[string]string{
	"invalid_certificate": "certificate", "certificate_expired": "certificate",
	"certificate_no_names": "certificate", "certificate_not_yet_valid": "certificate",
	"invalid_key": "key", "key_encrypted": "key", "key_mismatch": "key",
}

// certificate vérifie la saisie. previous, s'il n'est pas nul, garde son
// certificat et sa clé quand les deux champs sont vides.
func (in customCertInput) certificate(previous *store.Certificate, now time.Time) (store.Certificate, []host.FieldError) {
	var errs []host.FieldError
	add := func(field, code string) { errs = append(errs, host.FieldError{Field: field, Code: code}) }
	c := store.Certificate{Name: strings.TrimSpace(in.Name)}
	if previous != nil {
		c.ID = previous.ID
	}
	if c.Name == "" {
		add("name", "required")
	} else if len(c.Name) > maxName {
		add("name", "invalid")
	}
	noCert, noKey := strings.TrimSpace(in.Certificate) == "", strings.TrimSpace(in.Key) == ""
	switch {
	case noCert && noKey && previous != nil:
		c.CertPEM, c.KeyPEM = previous.CertPEM, previous.KeyPEM
	case noCert || noKey:
		if noCert {
			add("certificate", "required")
		}
		if noKey {
			add("key", "required")
		}
	default:
		p, code := certs.Parse(in.Certificate, in.Key, now)
		if code != "" {
			errs = append(errs, host.FieldError{Field: certFields[code], Code: code})
		}
		c.CertPEM, c.KeyPEM = p.CertPEM, p.KeyPEM
	}
	return c, errs
}

// certDetail résume c pour le journal ; previous nil à la création.
func certDetail(c store.Certificate, previous *store.Certificate) string {
	summary := func(c store.Certificate) string {
		p, err := certs.Describe(c.CertPEM)
		if err != nil {
			return "?"
		}
		return strings.Join(p.Names, ", ") + " (" + p.NotAfter.UTC().Format(time.DateOnly) + ")"
	}
	if previous == nil {
		return summary(c)
	}
	var out []string
	if previous.Name != c.Name {
		out = append(out, "name: "+previous.Name+" → "+c.Name)
	}
	if previous.CertPEM != c.CertPEM || previous.KeyPEM != c.KeyPEM {
		out = append(out, "certificate: "+summary(*previous)+" → "+summary(c))
	}
	return strings.Join(out, "; ")
}

// errUncovered : un certificat ne vaut plus pour ces noms d'hôtes.
type errUncovered []string

// Error nomme les domaines.
func (e errUncovered) Error() string { return strings.Join(e, ", ") }

// uncovered renvoie les noms de h que c ne couvre pas.
func uncovered(c store.Certificate, h host.Host) ([]string, error) {
	p, err := certs.Describe(c.CertPEM)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(h.Domains), p.Covers), nil
}

// checkHostCertificate refuse un hôte dont le certificat importé ne couvre pas
// tous les noms : les navigateurs le rejetteraient.
func checkHostCertificate(ctx context.Context, tx *sql.Tx, h host.Host) error {
	if h.CertificateID == nil {
		return nil
	}
	c, err := store.CertificateIn(ctx, tx, *h.CertificateID)
	if err != nil {
		return err
	}
	missing, err := uncovered(c, h)
	if err != nil || len(missing) == 0 {
		return err
	}
	return errInvalid{{Field: "certificateId", Code: "certificate_mismatch"}}
}

// createCustomCert importe un certificat.
func (rt *router) createCustomCert(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in customCertInput
	if !readJSON(w, r, &in) {
		return
	}
	c, errs := in.certificate(nil, rt.config.Now())
	if len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation", "fields": errs})
		return
	}
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "certificate.create", func(tx *sql.Tx) (auditInfo, error) {
		return auditInfo{Object: c.Name, Detail: certDetail(c, nil)}, store.SaveCertificate(tx, &c)
	})
	rt.writeCustomCert(w, r, http.StatusCreated, c, err)
}

// updateCustomCert renomme un certificat, ou le remplace s'il couvre encore tous
// les noms des hôtes qui l'utilisent.
func (rt *router) updateCustomCert(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in customCertInput
	if !readJSON(w, r, &in) {
		return
	}
	var c store.Certificate
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "certificate.update", func(tx *sql.Tx) (auditInfo, error) {
		previous, err := store.CertificateIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		var errs []host.FieldError
		if c, errs = in.certificate(&previous, rt.config.Now()); len(errs) > 0 {
			return auditInfo{}, errInvalid(errs)
		}
		state, err := store.SnapshotIn(r.Context(), tx)
		if err != nil {
			return auditInfo{}, err
		}
		var missing errUncovered
		for _, h := range state.Hosts {
			if h.CertificateID == nil || *h.CertificateID != id {
				continue
			}
			names, err := uncovered(c, h)
			if err != nil {
				return auditInfo{}, err
			}
			missing = append(missing, names...)
		}
		if len(missing) > 0 {
			return auditInfo{}, missing
		}
		return auditInfo{Object: c.Name, Detail: certDetail(c, &previous)}, store.SaveCertificate(tx, &c)
	})
	rt.writeCustomCert(w, r, http.StatusOK, c, err)
}

// writeCustomCert répond avec le certificat enregistré, ou l'erreur err.
func (rt *router) writeCustomCert(w http.ResponseWriter, r *http.Request, status int, c store.Certificate, err error) {
	if err != nil {
		customCertError(w, err)
		return
	}
	hosts, err := rt.service.store.ListHosts(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	v, err := customView(c, hosts, rt.config.Now())
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, status, v)
}

// deleteCustomCert supprime un certificat qu'aucun hôte n'utilise.
func (rt *router) deleteCustomCert(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "certificate.delete", func(tx *sql.Tx) (auditInfo, error) {
		c, err := store.CertificateIn(r.Context(), tx, id)
		if err != nil {
			return auditInfo{}, err
		}
		return auditInfo{Object: c.Name, Detail: certDetail(c, nil)}, store.DeleteCertificate(tx, id)
	})
	if err != nil {
		customCertError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// customCertError traduit une erreur de changement d'un certificat importé.
func customCertError(w http.ResponseWriter, err error) {
	var missing errUncovered
	switch {
	case errors.As(err, &missing):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "certificate_mismatch", "detail": missing.Error()})
	case errors.Is(err, store.ErrCertificateInUse):
		fail(w, http.StatusConflict, "certificate_in_use")
	default:
		accountError(w, err)
	}
}
