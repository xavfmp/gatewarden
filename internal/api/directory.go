package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"gatewarden/internal/directory"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// directoryRoutes déclare les réglages de l'annuaire LDAP.
func (rt *router) directoryRoutes() {
	rt.mux.HandleFunc("GET /api/directory", rt.requireUser(rt.getDirectory))
	rt.mux.HandleFunc("PUT /api/directory", rt.requireUser(rt.saveDirectory))
	rt.mux.HandleFunc("POST /api/directory/test", rt.requireUser(rt.testDirectory))
	// Le mot de passe enregistré est masqué des journaux dès le démarrage.
	if d, err := rt.service.store.Directory(context.Background()); err == nil && d.Password != "" {
		rt.service.Secrets.Add(d.Password)
	}
}

// directoryView est l'annuaire tel que l'API le montre : le mot de passe n'en
// ressort jamais, on sait seulement s'il y en a un.
type directoryView struct {
	store.Directory
	HasPassword bool             `json:"hasPassword"`
	Status      directory.Status `json:"status"`
}

// directoryView masque d.
func (rt *router) directoryView(d store.Directory) directoryView {
	v := directoryView{Directory: d, HasPassword: d.Password != ""}
	if rt.config.Directory != nil {
		v.Status = rt.config.Directory.Status()
		v.Status.Detail = rt.service.Secrets.Redact(v.Status.Detail)
	}
	return v
}

// getDirectory renvoie les réglages.
func (rt *router) getDirectory(w http.ResponseWriter, r *http.Request, _ store.Session) {
	d, err := rt.service.store.Directory(r.Context())
	reply(w, http.StatusOK, rt.directoryView(d), err)
}

// directoryInput est la saisie des réglages.
type directoryInput struct {
	store.Directory
	Password string `json:"password"` // vide : celui qui est enregistré
	Name     string `json:"name"`     // personne cherchée par un essai
}

// settings vérifie la saisie. Le mot de passe enregistré ne complète que le même
// compte à la même adresse : sinon il partirait vers un autre serveur.
func (rt *router) settings(in directoryInput, previous store.Directory) (store.Directory, error) {
	d := in.Directory
	for _, s := range []*string{&d.URL, &d.CA, &d.BindDN, &d.Base, &d.Filter, &d.AttrID, &d.AttrName, &d.AttrDisplay, &d.AttrMail, &d.AttrGroups, &d.GroupFilter} {
		*s = strings.TrimSpace(*s)
	}
	d.URL = strings.TrimSuffix(d.URL, "/")
	d.Password = in.Password
	if d.Password == "" && d.URL == previous.URL && d.StartTLS == previous.StartTLS && d.BindDN == previous.BindDN {
		d.Password = previous.Password
	}
	if d.BindDN == "" {
		d.Password = ""
	}
	if d.Password != "" {
		rt.service.Secrets.Add(d.Password)
	}
	if errs := directory.Check(d); len(errs) > 0 {
		return d, errInvalid(errs)
	}
	return d, nil
}

// saveDirectory remplace les réglages.
func (rt *router) saveDirectory(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in directoryInput
	if !readJSON(w, r, &in) {
		return
	}
	var d store.Directory
	err := rt.memberChange(r, s, "directory.update", func(tx *sql.Tx) (auditInfo, error) {
		previous, err := store.DirectoryIn(r.Context(), tx)
		if err != nil {
			return auditInfo{}, err
		}
		if d, err = rt.settings(in, previous); err != nil {
			return auditInfo{}, err
		}
		state := "off"
		if d.Enabled {
			state = "on"
		}
		return auditInfo{Object: d.URL, Detail: state}, store.SaveDirectory(tx, &d)
	})
	if err == nil && rt.config.Directory != nil {
		rt.config.Directory.Forget()
	}
	reply(w, http.StatusOK, rt.directoryView(d), err)
}

// testDirectory cherche une personne avec les réglages saisis, sans rien
// enregistrer, et montre ce que Gatewarden en retiendrait.
func (rt *router) testDirectory(w http.ResponseWriter, r *http.Request, _ store.Session) {
	var in directoryInput
	if !readJSON(w, r, &in) {
		return
	}
	previous, err := rt.service.store.Directory(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	in.Enabled = true // pour vérifier toute la saisie
	d, err := rt.settings(in, previous)
	if name := strings.TrimSpace(in.Name); name == "" {
		err = errInvalid{host.FieldError{Field: "name", Code: "required"}}
	}
	if err != nil {
		hostError(w, err)
		return
	}
	m, err := directory.Test(r.Context(), d, strings.TrimSpace(in.Name))
	var failure *directory.Failure
	switch {
	case errors.As(err, &failure):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": failure.Code, "detail": rt.service.Secrets.Redact(failure.Error())})
	case errors.Is(err, directory.ErrAmbiguous):
		fail(w, http.StatusUnprocessableEntity, "directory_ambiguous")
	case errors.Is(err, directory.ErrDenied):
		fail(w, http.StatusUnprocessableEntity, "directory_nobody")
	default:
		reply(w, http.StatusOK, m, err)
	}
}
