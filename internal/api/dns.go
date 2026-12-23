package api

import (
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"

	"gatewarden/internal/dnsprovider"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// maxName borne le nom d'un compte.
const maxName = 100

// dnsRoutes déclare les fournisseurs et les comptes DNS.
func (rt *router) dnsRoutes() {
	rt.mux.HandleFunc("GET /api/dns/providers", rt.requireUser(func(w http.ResponseWriter, _ *http.Request, _ store.Session) {
		writeJSON(w, http.StatusOK, dnsprovider.All())
	}))
	rt.mux.HandleFunc("GET /api/dns/accounts", rt.requireUser(rt.listAccounts))
	rt.mux.HandleFunc("POST /api/dns/accounts", rt.requireUser(rt.createAccount))
	rt.mux.HandleFunc("PUT /api/dns/accounts/{id}", rt.requireUser(rt.updateAccount))
	rt.mux.HandleFunc("DELETE /api/dns/accounts/{id}", rt.requireUser(rt.deleteAccount))
}

// accountView est un compte tel que l'API le montre : jamais les secrets,
// seulement ceux qui sont renseignés.
type accountView struct {
	ID         int64             `json:"id"`
	Name       string            `json:"name"`
	Provider   string            `json:"provider"`
	Values     map[string]string `json:"values"`
	SecretsSet []string          `json:"secretsSet"`
}

// view masque un compte. Un réglage absent du catalogue est tu, par prudence.
func view(a store.DNSAccount) accountView {
	v := accountView{ID: a.ID, Name: a.Name, Provider: a.Provider, Values: map[string]string{}, SecretsSet: []string{}}
	provider, _ := dnsprovider.Find(a.Provider)
	for _, f := range provider.Fields {
		switch value := a.Settings[f.Key]; {
		case value == "":
		case f.Secret:
			v.SecretsSet = append(v.SecretsSet, f.Key)
		default:
			v.Values[f.Key] = value
		}
	}
	slices.Sort(v.SecretsSet)
	return v
}

// listAccounts renvoie les comptes, sans leurs secrets.
func (rt *router) listAccounts(w http.ResponseWriter, r *http.Request, _ store.Session) {
	accounts, err := rt.service.store.ListDNSAccounts(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	out := []accountView{}
	for _, a := range accounts {
		out = append(out, view(a))
	}
	writeJSON(w, http.StatusOK, out)
}

// accountInput est la saisie d'un compte.
type accountInput struct {
	Name     string            `json:"name"`
	Provider string            `json:"provider"`
	Settings map[string]string `json:"settings"`
	Clear    []string          `json:"clear"` // secrets à effacer au lieu de les conserver
}

// account vérifie la saisie et construit le compte. previous, s'il n'est pas nul,
// fournit les secrets laissés vides, pour le même fournisseur seulement et à la
// même adresse : sinon un secret enregistré partirait vers un autre serveur.
func (in accountInput) account(previous *store.DNSAccount) (store.DNSAccount, []host.FieldError) {
	a := store.DNSAccount{Name: strings.TrimSpace(in.Name), Provider: in.Provider, Settings: map[string]string{}}
	for key, value := range in.Settings {
		if value = strings.TrimSpace(value); value != "" {
			a.Settings[key] = value
		}
	}
	if previous != nil {
		a.ID = previous.ID
		if provider, ok := dnsprovider.Find(a.Provider); ok && previous.Provider == a.Provider &&
			previous.Settings["server_url"] == a.Settings["server_url"] {
			for _, f := range provider.Fields {
				if f.Secret && a.Settings[f.Key] == "" && previous.Settings[f.Key] != "" && !slices.Contains(in.Clear, f.Key) {
					a.Settings[f.Key] = previous.Settings[f.Key]
				}
			}
		}
	}
	var errs []host.FieldError
	if a.Name == "" {
		errs = append(errs, host.FieldError{Field: "name", Code: "required"})
	} else if len(a.Name) > maxName {
		errs = append(errs, host.FieldError{Field: "name", Code: "invalid"})
	}
	return a, append(errs, dnsprovider.Check(a.Provider, a.Settings)...)
}

// createAccount ajoute un compte DNS.
func (rt *router) createAccount(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in accountInput
	if !readJSON(w, r, &in) {
		return
	}
	a, errs := in.account(nil)
	if len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation", "fields": errs})
		return
	}
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "dns.create", func(tx *sql.Tx) (auditInfo, error) {
		return auditInfo{Object: a.Name, Detail: a.Provider}, store.SaveDNSAccount(tx, &a)
	})
	if err != nil {
		accountError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, view(a))
}

// errInvalidAccount transporte les erreurs de saisie hors de la transaction.
type errInvalidAccount []host.FieldError

// Error nomme l'échec.
func (errInvalidAccount) Error() string { return "compte DNS non valide" }

// updateAccount modifie un compte ; Caddy est rechargé avec les nouveaux
// réglages, ou rien n'est enregistré.
func (rt *router) updateAccount(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in accountInput
	if !readJSON(w, r, &in) {
		return
	}
	var a store.DNSAccount
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "dns.update", func(tx *sql.Tx) (auditInfo, error) {
		accounts, err := store.DNSAccountsIn(r.Context(), tx)
		if err != nil {
			return auditInfo{}, err
		}
		i := slices.IndexFunc(accounts, func(x store.DNSAccount) bool { return x.ID == id })
		if i < 0 {
			return auditInfo{}, store.ErrNotFound
		}
		var errs []host.FieldError
		if a, errs = in.account(&accounts[i]); len(errs) > 0 {
			return auditInfo{}, errInvalidAccount(errs)
		}
		return auditInfo{Object: a.Name, Detail: a.Provider}, store.SaveDNSAccount(tx, &a)
	})
	if err != nil {
		accountError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view(a))
}

// deleteAccount retire un compte qu'aucun hôte n'utilise.
func (rt *router) deleteAccount(w http.ResponseWriter, r *http.Request, s store.Session) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := rt.service.change(r.Context(), rt.config.Now(), s.Email, "dns.delete", func(tx *sql.Tx) (auditInfo, error) {
		accounts, err := store.DNSAccountsIn(r.Context(), tx)
		if err != nil {
			return auditInfo{}, err
		}
		i := slices.IndexFunc(accounts, func(x store.DNSAccount) bool { return x.ID == id })
		if i < 0 {
			return auditInfo{}, store.ErrNotFound
		}
		return auditInfo{Object: accounts[i].Name, Detail: accounts[i].Provider}, store.DeleteDNSAccount(tx, id)
	})
	if err != nil {
		accountError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// accountError traduit une erreur de changement d'un compte.
func accountError(w http.ResponseWriter, err error) {
	var invalid errInvalidAccount
	switch {
	case errors.As(err, &invalid):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation", "fields": []host.FieldError(invalid)})
	case errors.Is(err, store.ErrNameTaken):
		fail(w, http.StatusConflict, "name_taken")
	case errors.Is(err, store.ErrDNSInUse):
		fail(w, http.StatusConflict, "dns_in_use")
	default:
		hostError(w, err)
	}
}
