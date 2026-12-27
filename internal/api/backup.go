package api

import (
	"database/sql"
	"errors"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/backup"
	"gatewarden/internal/store"
	"gatewarden/internal/version"
)

// uploadTime est le temps laissé pour envoyer une sauvegarde ; réglable par les
// tests.
var uploadTime = 5 * time.Minute

// backupRoutes déclare la sauvegarde et la restauration.
func (rt *router) backupRoutes() {
	rt.mux.HandleFunc("POST /api/backup", rt.requireUser(rt.createBackup))
	rt.mux.HandleFunc("POST /api/restore", rt.requireUser(rt.restore))
	rt.mux.HandleFunc("POST /api/setup/restore", rt.setupRestore)
}

// passwordAttempts est la clé des essais d'une session ouverte. Elle ne dépend ni de
// l'adresse ni du compte : un inconnu qui épuise les essais de connexion, ou le voleur d'une
// autre session, bloquerait sinon aussi l'administrateur au travail. En ouvrir une de plus
// demande déjà le mot de passe. rt.session n'a laissé que le bon cookie dans r.
func passwordAttempts(r *http.Request) string {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "session:"
	}
	return "session:" + auth.HashToken(c.Value)
}

// checkPassword est la première moitié de confirm, que les actions sensibles doivent
// appeler plutôt que celle-ci. Il vérifie que password est celui du compte connecté, avec la même
// limite d'essais qu'à la connexion : une session volée ne permet pas de le
// deviner. En cas de refus, la réponse est écrite. id et hash sont à revérifier
// avec store.PasswordUnchanged avant de modifier le compte.
func (rt *router) checkPassword(w http.ResponseWriter, r *http.Request, s store.Session, password string) (id int64, hash string, ok bool) {
	attempts := passwordAttempts(r)
	if !rt.throttle.Allow(attempts) {
		fail(w, http.StatusTooManyRequests, "throttled")
		return 0, "", false
	}
	id, hash, err := rt.service.store.Credentials(r.Context(), s.Email)
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusUnauthorized, "unauthorized") // compte supprimé à l'instant
		return 0, "", false
	}
	if err != nil {
		internalError(w, err)
		return 0, "", false
	}
	if len(password) > auth.MaxPassword || !auth.VerifyPassword(hash, password) {
		fail(w, http.StatusUnauthorized, "invalid_credentials")
		return 0, "", false
	}
	rt.throttle.Reset(attempts)
	return id, hash, true
}

// tempFile crée un fichier de passage privé dans le dossier de données ; done le
// ferme et l'efface.
func (rt *router) tempFile() (f *os.File, done func(), err error) {
	dir := backup.TempDir(rt.config.DataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	if f, err = os.CreateTemp(dir, "transfer-"); err != nil {
		return nil, nil, err
	}
	return f, func() {
		f.Close()
		if err := os.Remove(f.Name()); err != nil {
			log.Printf("fichier de passage non supprimé : %v", err)
		}
	}, nil
}

// createBackup renvoie une sauvegarde chiffrée. Le mot de passe est redemandé :
// le fichier contient toutes les clés privées.
func (rt *router) createBackup(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in struct{ Password, Code, Passphrase string }
	if !readJSON(w, r, &in) {
		return
	}
	if !auth.ValidPassword(in.Passphrase) {
		fail(w, http.StatusUnprocessableEntity, "weak_passphrase")
		return
	}
	// Le chiffrement demande 256 Mio : une seule opération à la fois.
	if !rt.backup.TryLock() {
		fail(w, http.StatusConflict, "backup_busy")
		return
	}
	defer rt.backup.Unlock()
	if _, _, ok := rt.confirm(w, r, s, in.Password, in.Code); !ok {
		return
	}
	// Tout est écrit avant de répondre : un échec reste une erreur lisible, pas un
	// téléchargement tronqué.
	f, done, err := rt.tempFile()
	if err != nil {
		internalError(w, err)
		return
	}
	defer done()
	now := rt.config.Now()
	if err := backup.Write(r.Context(), f, rt.service.store, rt.config.DataDir, version.Version, in.Passphrase, now); errors.Is(err, backup.ErrTooLarge) {
		fail(w, http.StatusInsufficientStorage, "backup_oversize")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	name := "gatewarden-" + now.UTC().Format("2006-01-02-1504") + ".age"
	err = rt.service.store.Tx(r.Context(), func(tx *sql.Tx) error {
		return store.AddAudit(tx, now, s.Email, "backup.create", name, "")
	})
	if err != nil {
		internalError(w, err)
		return
	}
	sendFile(w, f, name)
}

// restore remplace tout l'état par une sauvegarde, puis redémarre.
func (rt *router) restore(w http.ResponseWriter, r *http.Request, s store.Session) {
	rt.receiveBackup(w, r, s.Email, func(fields map[string]string) bool {
		_, _, ok := rt.confirm(w, r, s, fields["password"], fields["code"])
		return ok
	})
}

// setupRestore restaure une machine neuve, aux mêmes conditions que la création
// du premier compte.
func (rt *router) setupRestore(w http.ResponseWriter, r *http.Request) {
	if !rt.setupOpen(w, r) { // avant de lire quoi que ce soit
		return
	}
	rt.receiveBackup(w, r, "initialisation", func(fields map[string]string) bool {
		return rt.setupToken(w, fields["token"])
	})
}

// receiveBackup lit un formulaire dont les champs texte précèdent le fichier.
// allowed décide d'après ces champs, et répond en cas de refus ; ce n'est
// qu'ensuite que le fichier est lu, vérifié et préparé au nom de user.
func (rt *router) receiveBackup(w http.ResponseWriter, r *http.Request, user string, allowed func(map[string]string) bool) {
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "multipart/form-data" {
		fail(w, http.StatusUnsupportedMediaType, "bad_request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, backup.MaxFile+(64<<10)) // le formulaire en plus du fichier
	form, err := r.MultipartReader()
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	fields, file, ok := readFields(form)
	if !ok {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	if !allowed(fields) {
		return
	}
	// Ni le verrou ni le délai plus long ne sont donnés avant ce point : un
	// visiteur empêcherait toute sauvegarde avec un envoi laissé en suspens.
	// Une restauration réussie garde le verrou : rien ne doit toucher à ce qui est
	// prêt avant le redémarrage.
	if !rt.backup.TryLock() {
		fail(w, http.StatusConflict, "backup_busy")
		return
	}
	staged := false
	defer func() {
		if !staged {
			rt.backup.Unlock()
		}
	}()
	// Le délai de lecture du serveur est fait pour de petites requêtes. Un
	// serveur de test ne sait pas le changer : l'erreur est sans conséquence.
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(uploadTime))
	f, done, err := rt.tempFile()
	if err != nil {
		internalError(w, err)
		return
	}
	defer done()
	size, err := io.Copy(f, io.LimitReader(file, backup.MaxFile+1))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge) || size > backup.MaxFile:
		fail(w, http.StatusRequestEntityTooLarge, "backup_too_large")
		return
	case errors.Is(err, os.ErrDeadlineExceeded):
		fail(w, http.StatusRequestTimeout, "upload_timeout")
		return
	case err != nil:
		log.Printf("réception de la sauvegarde interrompue : %v", err)
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		internalError(w, err)
		return
	}
	switch err := backup.Stage(r.Context(), f, fields["passphrase"], rt.config.DataDir, user, rt.config.Now()); {
	case errors.Is(err, backup.ErrPassphrase):
		fail(w, http.StatusUnprocessableEntity, "backup_passphrase")
		return
	case errors.Is(err, backup.ErrTooNew):
		fail(w, http.StatusUnprocessableEntity, "backup_too_new")
		return
	case errors.Is(err, backup.ErrInvalid):
		log.Printf("sauvegarde refusée : %v", err)
		fail(w, http.StatusUnprocessableEntity, "backup_invalid")
		return
	case err != nil:
		internalError(w, err)
		return
	}
	staged = true
	log.Printf("restauration demandée par %s : redémarrage", user)
	writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
	rt.config.Restart() // attend la fin des requêtes, donc de cette réponse
}

// readFields lit les champs texte de form, jusqu'au fichier.
func readFields(form *multipart.Reader) (map[string]string, *multipart.Part, bool) {
	fields := map[string]string{}
	for len(fields) < 5 {
		part, err := form.NextPart()
		if err != nil {
			return nil, nil, false
		}
		if part.FormName() == "file" {
			return fields, part, true
		}
		value, err := io.ReadAll(io.LimitReader(part, 4<<10))
		if err != nil {
			return nil, nil, false
		}
		fields[part.FormName()] = string(value)
	}
	return nil, nil, false
}
