package autobackup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"net"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"gatewarden/internal/store"
)

// sftpServer range les copies sur un serveur SSH, par SFTP : c'est ce que la commande scp
// emploie elle-même depuis OpenSSH 9.
type sftpServer struct {
	store.BackupToSFTP
	key string // clé privée de Gatewarden, PEM
}

// NewKey crée une clé SSH pour Gatewarden.
func NewKey() (private string, err error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(key, "gatewarden")
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(block)), nil
}

// PublicKey renvoie la ligne à ajouter à authorized_keys ; vide sans clé.
func PublicKey(private string) string {
	signer, err := ssh.ParsePrivateKey([]byte(private))
	if err != nil {
		return ""
	}
	return hostKey(signer.PublicKey()) + " gatewarden"
}

// hostKey écrit une clé publique sur une ligne, sans commentaire.
func hostKey(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// Fingerprint renvoie l'empreinte d'une clé publique et son type, tels que ssh-keygen les
// montre ; vide si la clé n'est pas valable.
func Fingerprint(key string) string {
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		return ""
	}
	kind := strings.TrimPrefix(parsed.Type(), "ssh-") // « ssh-ed25519 », « ecdsa-sha2-nistp256 »
	kind, _, _ = strings.Cut(kind, "-")
	return ssh.FingerprintSHA256(parsed) + " (" + strings.ToUpper(kind) + ")"
}

// closing borne la fermeture d'une connexion, que la bibliothèque attend du serveur.
const closing = 3 * time.Second

// maxListing borne ce qu'un serveur envoie pendant une liste : la bibliothèque garde tous les
// noms en mémoire, et un serveur malveillant n'en finirait pas.
const maxListing = 16 << 20

// limitedConn est une connexion dont on ne lit pas plus de left octets. over dit que la
// limite a été atteinte : la bibliothèque ne rend pas l'erreur telle quelle.
type limitedConn struct {
	net.Conn
	left int64
	over *atomic.Bool
}

func (c *limitedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		c.over.Store(true)
		return 0, &Error{Code: CodeCrowded}
	}
	n, err := c.Conn.Read(p[:min(int64(len(p)), c.left)])
	c.left -= int64(n)
	return n, err
}

// open se connecte, sans lire plus de maxListing octets en tout si over n'est pas nil ; over
// dit alors si la limite a été atteinte. done ferme tout.
func (s *sftpServer) open(ctx context.Context, over *atomic.Bool) (client *sftp.Client, done func(), err error) {
	signer, err := ssh.ParsePrivateKey([]byte(s.key))
	if err != nil {
		return nil, nil, &Error{Code: CodeAuth}
	}
	seen := "" // clé présentée par le serveur
	config := &ssh.ClientConfig{
		User: s.User,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		// Appelée avant l'authentification : un inconnu ne reçoit rien.
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			seen = hostKey(key)
			if seen != s.HostKey {
				return &Error{Code: CodeHostKey, HostKey: seen}
			}
			return nil
		},
		// Sans clé connue, celle dont le guide fait comparer l'empreinte, d'abord.
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
	}
	if known, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.HostKey)); err == nil {
		// Un serveur a plusieurs clés : lui demander celle qu'on connaît.
		config.HostKeyAlgorithms = []string{known.Type()}
		if known.Type() == ssh.KeyAlgoRSA {
			config.HostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
		}
	}
	address := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	conn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, failure(ctx, err)
	}
	if over != nil {
		conn = &limitedConn{conn, maxListing, over}
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() }) // un serveur figé rend ainsi la main
	secured, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		stop()
		conn.Close()
		var known *Error
		var algorithms *ssh.AlgorithmNegotiationError
		switch {
		case errors.As(err, &known):
			return nil, nil, known
		case ctx.Err() != nil:
			return nil, nil, failure(ctx, err)
		case errors.As(err, &algorithms) && s.HostKey != "":
			return nil, nil, &Error{Code: CodeHostKey} // il n'a plus la clé qu'on connaît
		case strings.Contains(err.Error(), "unable to authenticate"):
			return nil, nil, &Error{Code: CodeAuth}
		}
		return nil, nil, failure(ctx, err)
	}
	session := ssh.NewClient(secured, channels, requests)
	client, err = sftp.NewClient(session)
	if err != nil {
		stop()
		session.Close()
		if ctx.Err() != nil {
			return nil, nil, failure(ctx, err)
		}
		return nil, nil, &Error{Code: CodeRejected} // connecté, mais SFTP est coupé
	}
	return client, func() {
		watchdog := time.AfterFunc(closing, func() { conn.Close() }) // le serveur peut s'être figé
		client.Close()
		session.Close()
		watchdog.Stop()
		stop()
	}, nil
}

// path est le chemin de name sur le serveur ; un dossier vide est celui où l'on arrive.
func (s *sftpServer) path(name string) string { return path.Join(s.Dir, name) }

// refused traduit une erreur du serveur SFTP.
func refused(ctx context.Context, err error) error {
	var status *sftp.StatusError
	if errors.As(err, &status) && status.FxCode() == sftp.ErrSSHFxFailure {
		return &Error{Code: CodeRejected}
	}
	return failure(ctx, err)
}

// Put crée le dossier s'il manque, écrit sous un nom provisoire, puis renomme.
func (s *sftpServer) Put(ctx context.Context, name string, r io.ReadSeeker, size int64) error {
	c, done, err := s.open(ctx, nil)
	if err != nil {
		return err
	}
	defer done()
	if s.Dir != "" {
		if err := c.MkdirAll(s.Dir); err != nil {
			return refused(ctx, err)
		}
	}
	final := s.path(name)
	tmp := final + unfinished
	err = send(c, tmp, r)
	if err == nil {
		// Le renommage de base refuse d'écraser, et OpenSSH seul connaît l'autre.
		if _, ok := c.HasExtension("posix-rename@openssh.com"); ok {
			err = c.PosixRename(tmp, final)
		} else {
			c.Remove(final)
			err = c.Rename(tmp, final)
		}
	}
	if err == nil {
		return nil
	}
	translated := refused(ctx, err)
	// SFTP ne dit pas « plus de place », seulement « échec » : demander ce qu'il reste.
	if Code(translated) == CodeRejected {
		if disk, err := c.StatVFS(path.Dir(final)); err == nil && disk.FreeSpace() < uint64(size) {
			translated = &Error{Code: CodeFull}
		}
	}
	c.Remove(tmp)
	return translated
}

// send écrit r dans le fichier name du serveur.
func send(c *sftp.Client, name string, r io.Reader) error {
	w, err := c.Create(name)
	if err != nil {
		return err
	}
	w.Chmod(0o600) // au mieux : le contenu est chiffré
	if _, err = io.Copy(w, r); err == nil {
		if _, ok := c.HasExtension("fsync@openssh.com"); ok {
			err = w.Sync()
		}
	}
	return errors.Join(err, w.Close())
}

// List renvoie les fichiers du dossier.
func (s *sftpServer) List(ctx context.Context) ([]File, error) {
	var over atomic.Bool
	c, done, err := s.open(ctx, &over)
	if err != nil {
		return nil, err
	}
	defer done()
	entries, err := c.ReadDirContext(ctx, s.path("."))
	if over.Load() {
		return nil, &Error{Code: CodeCrowded}
	}
	if err != nil {
		return nil, refused(ctx, err)
	}
	var list []File
	for _, e := range entries {
		if e.Mode().IsRegular() && strings.HasPrefix(e.Name(), prefix) {
			list = append(list, File{e.Name(), e.Size()})
		}
	}
	return list, nil
}

// Size renvoie la taille d'un fichier, sans lire la liste du dossier.
func (s *sftpServer) Size(ctx context.Context, name string) (int64, error) {
	c, done, err := s.open(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer done()
	info, err := c.Stat(s.path(name))
	if err != nil {
		return 0, refused(ctx, err)
	}
	return info.Size(), nil
}

// Get lit un fichier.
func (s *sftpServer) Get(ctx context.Context, name string, w io.Writer) error {
	c, done, err := s.open(ctx, nil)
	if err != nil {
		return err
	}
	defer done()
	r, err := c.Open(s.path(name))
	if err != nil {
		return refused(ctx, err)
	}
	defer r.Close()
	return refused(ctx, copyFile(w, r))
}

// Delete efface un fichier.
func (s *sftpServer) Delete(ctx context.Context, name string) error {
	c, done, err := s.open(ctx, nil)
	if err != nil {
		return err
	}
	defer done()
	if err := c.Remove(s.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return refused(ctx, err)
	}
	return nil
}
