package api

import (
	"cmp"
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gatewarden/internal/autobackup"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// Backups fait les sauvegardes automatiques (voir autobackup.Service).
type Backups interface {
	Now() bool
	Running() bool
}

// fetchTime borne la lecture d'une copie à télécharger.
const fetchTime = 10 * time.Minute

// autoBackupRoutes déclare les sauvegardes automatiques.
func (rt *router) autoBackupRoutes() {
	rt.mux.HandleFunc("GET /api/backup/auto", rt.requireUser(rt.getAutoBackup))
	rt.mux.HandleFunc("PUT /api/backup/auto", rt.requireUser(rt.saveAutoBackup))
	rt.mux.HandleFunc("POST /api/backup/auto/test", rt.requireUser(rt.testDestination))
	rt.mux.HandleFunc("POST /api/backup/auto/key", rt.requireUser(rt.backupKey))
	rt.mux.HandleFunc("POST /api/backup/auto/run", rt.requireUser(rt.runBackup))
	rt.mux.HandleFunc("POST /api/backup/auto/check", rt.requireUser(rt.checkPassphrase))
	rt.mux.HandleFunc("GET /api/backup/files", rt.requireUser(rt.listCopies))
	rt.mux.HandleFunc("POST /api/backup/files/download", rt.requireUser(rt.downloadCopy))
	if a, err := rt.service.store.AutoBackup(context.Background()); err == nil {
		rt.hideBackupSecrets(a.Secrets)
	}
}

// hideBackupSecrets masque x des journaux et des messages.
func (rt *router) hideBackupSecrets(x store.BackupSecrets) {
	rt.service.Secrets.Add(x.Passphrase, x.S3Secret, x.WebDAV)
}

// backupStateView est l'état d'une destination ; les heures sont en secondes Unix, 0 pour
// jamais.
type backupStateView struct {
	OKAt    int64  `json:"okAt"`
	OKName  string `json:"okName"`
	OKSize  int64  `json:"okSize"`
	TriedAt int64  `json:"triedAt"`
	Code    string `json:"code"`
	Warning string `json:"warning"`
	Due     bool   `json:"due"` // attendue sans attendre l'heure : première copie, ou nouvel essai
}

// autoBackupView est ce que l'API montre des réglages : aucun secret n'en ressort, on sait
// seulement s'il existe.
type autoBackupView struct {
	store.AutoBackup
	HasPassphrase bool                       `json:"hasPassphrase"`
	HasS3Secret   bool                       `json:"hasS3Secret"`
	HasWebDAV     bool                       `json:"hasWebdavPassword"`
	PublicKey     string                     `json:"publicKey"`   // à ajouter à authorized_keys ; vide : pas de clé
	Fingerprint   string                     `json:"fingerprint"` // du serveur SSH accepté
	States        map[string]backupStateView `json:"states"`
	Next          int64                      `json:"next"` // prochaine sauvegarde ; 0 : aucune
	Running       bool                       `json:"running"`
}

// unixOrZero est t en secondes Unix, 0 si elle est nulle.
func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// autoBackupView masque a et y ajoute l'état.
func (rt *router) autoBackupView(ctx context.Context, a store.AutoBackup) (autoBackupView, error) {
	v := autoBackupView{AutoBackup: a, HasPassphrase: a.Secrets.Passphrase != "", HasS3Secret: a.Secrets.S3Secret != "", HasWebDAV: a.Secrets.WebDAV != "",
		PublicKey: autobackup.PublicKey(a.Secrets.SSHKey), Fingerprint: autobackup.Fingerprint(a.SFTP.HostKey), States: map[string]backupStateView{}}
	states, err := rt.service.store.BackupStates(ctx)
	if err != nil {
		return v, err
	}
	loc, err := time.LoadLocation(a.Zone)
	if err != nil {
		loc = time.UTC
	}
	now := rt.config.Now()
	for name, s := range states {
		v.States[name] = backupStateView{unixOrZero(s.OKAt), s.OKName, s.OKSize, unixOrZero(s.TriedAt), s.Code, s.Warning, autobackup.Due(now, s.OKAt, a.Hour, loc)}
	}
	if len(a.Enabled()) > 0 {
		v.Next = autobackup.Next(now, a.Hour, loc).Unix()
	}
	v.Running = rt.config.Backups != nil && rt.config.Backups.Running()
	return v, nil
}

// getAutoBackup renvoie les réglages et l'état.
func (rt *router) getAutoBackup(w http.ResponseWriter, r *http.Request, _ store.Session) {
	a, err := rt.service.store.AutoBackup(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	v, err := rt.autoBackupView(r.Context(), a)
	reply(w, http.StatusOK, v, err)
}

// autoBackupInput est la saisie des réglages. Un secret absent garde celui qui est
// enregistré, si le serveur est le même.
type autoBackupInput struct {
	store.AutoBackup
	Password       string  `json:"password"` // du compte connecté
	Code           string  `json:"code"`     // de sa double authentification
	Passphrase     *string `json:"passphrase"`
	S3Secret       *string `json:"s3Secret"`
	WebDAVPassword *string `json:"webdavPassword"`
	Destination    string  `json:"destination"` // à essayer
}

// settings complète la saisie avec les secrets de previous, sans jamais envoyer ceux d'un
// serveur à un autre.
func (in autoBackupInput) settings(previous store.AutoBackup) store.AutoBackup {
	a, old := in.AutoBackup, previous.Secrets
	for _, s := range []*string{&a.SFTP.Host, &a.SFTP.User, &a.SFTP.Dir, &a.SFTP.HostKey, &a.S3.Endpoint, &a.S3.Region, &a.S3.Bucket, &a.S3.Prefix,
		&a.S3.AccessKey, &a.WebDAV.URL, &a.WebDAV.Username} {
		*s = strings.TrimSpace(*s)
	}
	a.S3.Endpoint = strings.TrimRight(a.S3.Endpoint, "/")
	a.Installation = previous.Installation
	a.Secrets = store.BackupSecrets{
		SSHKey:   old.SSHKey,
		S3Secret: kept(in.S3Secret, old.S3Secret, origin(a.S3.Endpoint) == origin(previous.S3.Endpoint) && a.S3.AccessKey == previous.S3.AccessKey),
		WebDAV:   kept(in.WebDAVPassword, old.WebDAV, origin(a.WebDAV.URL) == origin(previous.WebDAV.URL) && a.WebDAV.Username == previous.WebDAV.Username),
		// Une phrase peut commencer ou finir par une espace : elle est gardée telle quelle.
		Passphrase: old.Passphrase,
	}
	if in.Passphrase != nil {
		a.Secrets.Passphrase = *in.Passphrase
	}
	if a.WebDAV.Username == "" {
		a.Secrets.WebDAV = ""
	}
	return a
}

// movedTo renvoie les destinations qui n'ont plus la même adresse : leur dernière réussite
// ne veut plus rien dire.
func movedTo(a, b store.AutoBackup) (names []string) {
	if a.SFTP.Host != b.SFTP.Host || a.SFTP.Port != b.SFTP.Port || a.SFTP.User != b.SFTP.User || a.SFTP.Dir != b.SFTP.Dir {
		names = append(names, store.BackupSFTP)
	}
	if a.S3.Endpoint != b.S3.Endpoint || a.S3.Bucket != b.S3.Bucket || a.S3.Prefix != b.S3.Prefix {
		names = append(names, store.BackupS3)
	}
	if a.WebDAV.URL != b.WebDAV.URL || a.WebDAV.Username != b.WebDAV.Username {
		names = append(names, store.BackupWebDAV)
	}
	return names
}

// autoBackupDetail résume les réglages pour le journal des changements, sans adresse.
func autoBackupDetail(a store.AutoBackup, newPhrase bool) string {
	return fmt.Sprintf("folder: %t; sftp: %t; s3: %t; webdav: %t; hour: %d; keepAll: %t; days: %d; weeks: %d; months: %d; newPassphrase: %t",
		a.Folder.Enabled, a.SFTP.Enabled, a.S3.Enabled, a.WebDAV.Enabled, a.Hour, a.Keep.All, a.Keep.Days, a.Keep.Weeks, a.Keep.Months, newPhrase)
}

// checked renvoie les réglages saisis, s'ils sont bons et partent bien de previous.
func (in autoBackupInput) checked(previous store.AutoBackup) (store.AutoBackup, error) {
	a := in.settings(previous)
	if a.Version != previous.Version {
		return a, store.ErrStale // avant de juger une saisie dépassée
	}
	errs := autobackup.Check(a)
	if a.SFTP.Enabled && autobackup.Fingerprint(a.SFTP.HostKey) == "" {
		errs = append(errs, host.FieldError{Field: "sftp.hostKey", Code: "backup_host_key"}) // pas encore acceptée
	}
	if len(errs) > 0 {
		return a, errInvalid(errs)
	}
	return a, nil
}

// saveAutoBackup remplace les réglages. Le mot de passe est redemandé : une session volée
// enverrait sinon toutes les clés privées, avec sa propre phrase, à son propre serveur, ou
// ferait effacer les anciennes copies.
func (rt *router) saveAutoBackup(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in autoBackupInput
	if !readJSON(w, r, &in) {
		return
	}
	// Une faute de saisie se dit avant de consommer un code à six chiffres.
	previous, err := rt.service.store.AutoBackup(r.Context())
	if err == nil {
		_, err = in.checked(previous)
	}
	if err != nil {
		memberError(w, err)
		return
	}
	if _, _, ok := rt.confirm(w, r, s, in.Password, in.Code); !ok {
		return
	}
	var a store.AutoBackup
	err = rt.memberChange(r, s, "backup.settings", func(tx *sql.Tx) (auditInfo, error) {
		previous, err := store.AutoBackupIn(r.Context(), tx)
		if err != nil {
			return auditInfo{}, err
		}
		if a, err = in.checked(previous); err != nil {
			return auditInfo{}, err
		}
		rt.hideBackupSecrets(a.Secrets)
		info := auditInfo{Detail: autoBackupDetail(a, a.Secrets.Passphrase != previous.Secrets.Passphrase)}
		return info, store.SaveAutoBackup(tx, &a, movedTo(previous, a), rt.config.Now())
	})
	if err != nil {
		memberError(w, err)
		return
	}
	v, err := rt.autoBackupView(r.Context(), a)
	reply(w, http.StatusOK, v, err)
}

// backupFailure répond la cause d'un échec de destination.
func backupFailure(w http.ResponseWriter, err error) {
	var known *autobackup.Error
	if !errors.As(err, &known) {
		internalError(w, err)
		return
	}
	out := map[string]string{"error": known.Code}
	if known.Status != 0 {
		out["detail"] = strconv.Itoa(known.Status)
	}
	if known.HostKey != "" {
		out["hostKey"], out["fingerprint"] = known.HostKey, autobackup.Fingerprint(known.HostKey)
	}
	writeJSON(w, http.StatusUnprocessableEntity, out)
}

// testDestination écrit, relit et efface un petit fichier avec les réglages saisis, sans
// rien enregistrer.
func (rt *router) testDestination(w http.ResponseWriter, r *http.Request, _ store.Session) {
	var in autoBackupInput
	if !readJSON(w, r, &in) {
		return
	}
	previous, err := rt.service.store.AutoBackup(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	a := in.settings(previous)
	rt.hideBackupSecrets(a.Secrets)
	d := autobackup.Open(a, in.Destination)
	if d == nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	if errs := autobackup.CheckOne(a, in.Destination); len(errs) > 0 {
		hostError(w, errInvalid(errs))
		return
	}
	warning, err := autobackup.Try(r.Context(), d, a.Installation)
	if err != nil {
		backupFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"warning": warning})
}

// backupKey crée la clé SSH de Gatewarden, et n'en rend que la partie publique. La
// remplacer demande le mot de passe : les copies s'arrêteraient.
func (rt *router) backupKey(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in struct {
		Renew          bool
		Password, Code string
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Renew {
		if _, _, ok := rt.confirm(w, r, s, in.Password, in.Code); !ok {
			return
		}
	}
	key := ""
	err := rt.memberChange(r, s, "backup.key", func(tx *sql.Tx) (auditInfo, error) {
		a, err := store.AutoBackupIn(r.Context(), tx)
		if err != nil {
			return auditInfo{}, err
		}
		if a.Secrets.SSHKey != "" && !in.Renew {
			return auditInfo{}, store.ErrStale // créée entre-temps
		}
		if key, err = autobackup.NewKey(); err != nil {
			return auditInfo{}, err
		}
		return auditInfo{}, store.SetBackupKey(tx, key)
	})
	reply(w, http.StatusOK, map[string]string{"publicKey": autobackup.PublicKey(key)}, err)
}

// runBackup lance une sauvegarde vers les destinations activées. Sa fin se lit dans
// GET /api/backup/auto.
func (rt *router) runBackup(w http.ResponseWriter, r *http.Request, _ store.Session) {
	a, err := rt.service.store.AutoBackup(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	if len(a.Enabled()) == 0 || rt.config.Backups == nil {
		fail(w, http.StatusUnprocessableEntity, "backup_no_destination")
		return
	}
	if !rt.config.Backups.Now() {
		fail(w, http.StatusConflict, "backup_busy")
		return
	}
	writeJSON(w, http.StatusAccepted, done)
}

// checkPassphrase dit si une phrase est celle des sauvegardes, avec la même limite d'essais
// qu'une connexion.
func (rt *router) checkPassphrase(w http.ResponseWriter, r *http.Request, _ store.Session) {
	var in struct{ Passphrase string }
	if !readJSON(w, r, &in) {
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !rt.throttle.Allow(ip) {
		fail(w, http.StatusTooManyRequests, "throttled")
		return
	}
	a, err := rt.service.store.AutoBackup(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	if a.Secrets.Passphrase == "" || subtle.ConstantTimeCompare([]byte(in.Passphrase), []byte(a.Secrets.Passphrase)) != 1 {
		fail(w, http.StatusUnprocessableEntity, "backup_passphrase")
		return
	}
	rt.throttle.Reset(ip)
	writeJSON(w, http.StatusOK, done)
}

// backupCopy est une copie rangée dans une destination.
type backupCopy struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	At   int64  `json:"at"` // secondes Unix
}

// backupCopies est le contenu d'une destination, ou la cause de l'échec.
type backupCopies struct {
	Destination string       `json:"destination"`
	Files       []backupCopy `json:"files"`
	Code        string       `json:"code"`
}

// listCopies renvoie les copies de cette installation, la plus récente d'abord.
func (rt *router) listCopies(w http.ResponseWriter, r *http.Request, _ store.Session) {
	a, err := rt.service.store.AutoBackup(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	names := a.Enabled()
	out := make([]backupCopies, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() {
			files, err := autobackup.List(r.Context(), autobackup.Open(a, name))
			out[i] = backupCopies{Destination: name, Files: []backupCopy{}, Code: autobackup.Code(err)}
			for _, f := range files {
				if at, ok := autobackup.Taken(f.Name, a.Installation); ok {
					out[i].Files = append(out[i].Files, backupCopy{f.Name, f.Size, at.Unix()})
				}
			}
			slices.SortFunc(out[i].Files, func(x, y backupCopy) int { return cmp.Compare(y.At, x.At) })
		})
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, out)
}

// downloadCopy renvoie une copie, telle quelle : chiffrée. Le mot de passe est redemandé,
// comme pour une sauvegarde manuelle.
func (rt *router) downloadCopy(w http.ResponseWriter, r *http.Request, s store.Session) {
	var in struct{ Destination, Name, Password, Code string }
	if !readJSON(w, r, &in) {
		return
	}
	a, err := rt.service.store.AutoBackup(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	// Le nom entre dans un chemin : seuls ceux que Gatewarden écrit sont acceptés.
	if !slices.Contains(a.Enabled(), in.Destination) || !autobackup.Owned(in.Name, a.Installation) {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	if _, _, ok := rt.confirm(w, r, s, in.Password, in.Code); !ok {
		return
	}
	f, done, err := rt.tempFile()
	if err != nil {
		internalError(w, err)
		return
	}
	defer done()
	ctx, cancel := context.WithTimeout(r.Context(), fetchTime)
	defer cancel()
	if err := autobackup.Open(a, in.Destination).Get(ctx, in.Name, f); err != nil {
		backupFailure(w, err)
		return
	}
	err = rt.memberChange(r, s, "backup.download", func(*sql.Tx) (auditInfo, error) { return auditInfo{Object: in.Name}, nil })
	if err != nil {
		internalError(w, err)
		return
	}
	sendFile(w, f, in.Name)
}

// sendFile propose f au téléchargement sous le nom name.
func sendFile(w http.ResponseWriter, f *os.File, name string) {
	size, err := f.Seek(0, io.SeekEnd)
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		internalError(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	h.Set("Cache-Control", "no-store")
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("envoi de la sauvegarde interrompu : %v", err)
	}
}
