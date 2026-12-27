package autobackup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"slices"
	"strings"
	"syscall"
	"time"

	"gatewarden/internal/backup"
	"gatewarden/internal/store"
)

// File est un fichier trouvé dans une destination.
type File struct {
	Name string
	Size int64
}

// Destination range des copies. Ses erreurs sont des *Error. ctx borne chaque appel, même
// si la destination ne répond plus.
type Destination interface {
	// Put écrit name. Un envoi interrompu ne laisse jamais de fichier de ce nom.
	Put(ctx context.Context, name string, r io.ReadSeeker, size int64) error
	// List renvoie les fichiers du dossier, y compris ceux de quelqu'un d'autre.
	List(ctx context.Context) ([]File, error)
	// Get écrit le contenu de name dans w.
	Get(ctx context.Context, name string, w io.Writer) error
	// Delete efface name ; qu'il n'existe plus n'est pas une erreur.
	Delete(ctx context.Context, name string) error
}

// Causes d'un échec, traduites par l'interface.
const (
	CodeAuth        = "backup_auth"        // identifiants ou droits refusés
	CodeMissing     = "backup_missing"     // dossier ou bucket introuvable
	CodeFull        = "backup_full"        // plus de place, ou quota atteint
	CodeReadOnly    = "backup_readonly"    // dossier en lecture seule
	CodeUnmounted   = "backup_unmounted"   // rien n'est monté sur FolderPath
	CodeUnreachable = "backup_unreachable" // nom introuvable, connexion refusée ou coupée
	CodeTimeout     = "backup_timeout"
	CodeCertificate = "backup_certificate" // certificat du serveur non valide
	CodeClock       = "backup_clock"       // horloge de cette machine refusée
	CodeRegion      = "backup_region"      // région S3 fausse
	CodeHostKey     = "backup_host_key"    // clé du serveur SSH inconnue, ou changée
	CodeRejected    = "backup_rejected"    // autre refus du serveur
	CodeSize        = "backup_size"        // la copie rangée n'a pas la bonne taille
	CodeOversize    = "backup_oversize"    // sauvegarde trop grosse pour être restaurée
	CodeInternal    = "internal"           // échec sur cette machine ; voir les journaux
	CodeCrowded     = "backup_crowded"     // trop de fichiers pour lire la liste
	CodeKeep        = "backup_keep"        // avertissement : anciennes copies non effacées
)

// Error dit pourquoi une opération a échoué, sans citer ni adresse ni secret.
type Error struct {
	Code    string
	Status  int    // réponse HTTP du serveur ; 0 : aucune
	HostKey string // clé présentée par le serveur SSH, avec CodeHostKey
}

// Error est écrite dans les journaux.
func (e *Error) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("%s (%d)", e.Code, e.Status)
	}
	return e.Code
}

// Code renvoie la cause de err ; vide : aucune erreur.
func Code(err error) string {
	var known *Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &known):
		return known.Code
	}
	return CodeInternal
}

// failure traduit err en *Error.
func failure(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var known *Error
	var network net.Error
	var verification *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	switch {
	case errors.As(err, &known):
		return known
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return &Error{Code: CodeTimeout}
	case errors.As(err, &verification), errors.As(err, &authority):
		return &Error{Code: CodeCertificate}
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return &Error{Code: CodeFull}
	case errors.Is(err, syscall.EROFS):
		return &Error{Code: CodeReadOnly}
	case errors.Is(err, fs.ErrPermission):
		return &Error{Code: CodeAuth}
	case errors.Is(err, fs.ErrNotExist):
		return &Error{Code: CodeMissing}
	}
	return &Error{Code: CodeUnreachable}
}

// Open renvoie la destination name de a, activée ou non ; nil si elle n'existe pas.
func Open(a store.AutoBackup, name string) Destination {
	switch name {
	case store.BackupFolder:
		return &folder{dir: FolderPath, mounts: mountInfo}
	case store.BackupSFTP:
		return &sftpServer{BackupToSFTP: a.SFTP, key: a.Secrets.SSHKey}
	case store.BackupS3:
		return &bucket{BackupToS3: a.S3, secret: a.Secrets.S3Secret, client: httpClient(), now: time.Now}
	case store.BackupWebDAV:
		return &webDAV{BackupToWebDAV: a.WebDAV, password: a.Secrets.WebDAV, client: httpClient()}
	}
	return nil
}

// roots remplace les autorités du système dans les tests.
var roots *x509.CertPool

// httpClient renvoie un client sans proxy ni redirection : un secret ne va qu'à l'adresse
// saisie.
func httpClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives:   true, // une copie par jour : rien à garder ouvert
			TLSClientConfig:     &tls.Config{RootCAs: roots},
			TLSHandshakeTimeout: 15 * time.Second,
			DialContext:         (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

const (
	// maxReply borne une réponse XML : mille noms y tiennent largement.
	maxReply = 2 << 20
	// cleaning borne l'effacement des anciennes copies, en tout.
	cleaning = 5 * time.Minute
	// quick borne ce qui n'est pas un envoi, et sending un envoi : 64 Mio à 1 Mbit/s
	// demandent neuf minutes.
	quick   = time.Minute
	sending = 30 * time.Minute
)

// copyFile écrit r dans w sans dépasser la taille d'une sauvegarde.
func copyFile(w io.Writer, r io.Reader) error {
	n, err := io.Copy(w, io.LimitReader(r, backup.MaxFile+1))
	if err == nil && n > backup.MaxFile {
		return &Error{Code: CodeSize}
	}
	return err
}

// Store range name, puis vérifie que la destination a bien size octets sous ce nom. Elle
// renvoie ce que la destination contient. Une copie qui ne passe pas est retirée ; celle d'un
// dossier trop rempli reste si sa taille est bonne, et l'erreur est alors CodeCrowded.
func Store(ctx context.Context, d Destination, name string, r io.ReadSeeker, size int64) ([]File, error) {
	put, cancel := context.WithTimeout(ctx, sending)
	defer cancel()
	if err := d.Put(put, name, r, size); err != nil {
		return nil, err
	}
	files, err := List(ctx, d)
	if err == nil && !slices.Contains(files, File{name, size}) {
		err = &Error{Code: CodeSize}
	}
	if sized, ok := d.(interface {
		Size(context.Context, string) (int64, error)
	}); ok && Code(err) == CodeCrowded {
		ctx, cancel := context.WithTimeout(ctx, quick)
		defer cancel()
		n, e := sized.Size(ctx, name)
		if e == nil && n == size {
			return nil, err
		}
		if err = e; e == nil {
			err = &Error{Code: CodeSize}
		}
	}
	if err != nil {
		remove(ctx, d, name) // au mieux : une copie douteuse ne doit pas en remplacer une bonne au tri
		return nil, err
	}
	return files, nil
}

// List est d.List avec un délai.
func List(ctx context.Context, d Destination) ([]File, error) {
	ctx, cancel := context.WithTimeout(ctx, quick)
	defer cancel()
	return d.List(ctx)
}

// remove est d.Delete avec un délai.
func remove(ctx context.Context, d Destination, name string) error {
	ctx, cancel := context.WithTimeout(ctx, quick)
	defer cancel()
	return d.Delete(ctx, name)
}

// Try écrit, relit et efface un petit fichier. warning vaut CodeKeep si tout marche sauf
// l'effacement, ce qui peut être voulu.
func Try(ctx context.Context, d Destination, id string) (warning string, err error) {
	ctx, cancel := context.WithTimeout(ctx, quick)
	defer cancel()
	const text = "Essai de Gatewarden. Ce fichier peut être effacé.\n"
	name := prefix + id + "-test.txt"
	if _, err := Store(ctx, d, name, strings.NewReader(text), int64(len(text))); err != nil {
		if Code(err) == CodeCrowded {
			d.Delete(ctx, name) // au mieux
		}
		return "", err
	}
	var back strings.Builder
	if err := d.Get(ctx, name, &back); err != nil {
		return "", err
	}
	if back.String() != text {
		return "", &Error{Code: CodeSize}
	}
	if err := d.Delete(ctx, name); err != nil {
		return CodeKeep, nil
	}
	return "", nil
}
