// Package backup écrit, relit et met en place les sauvegardes de Gatewarden.
//
// Une sauvegarde est une archive tar compressée par gzip et chiffrée par age avec
// une phrase secrète (« age -d fichier | tar -xz » l'ouvre sans Gatewarden).
// Elle contient, dans cet ordre, manifest.json, la base et les certificats,
// comptes ACME et autorité interne de Caddy.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"

	"gatewarden/internal/store"
)

const (
	format       = 1 // version du format, augmentée si une ancienne version ne sait plus le lire
	manifestName = "manifest.json"
	databaseName = "gatewarden.db"
	caddyName    = "caddy"
	// workFactor est le coût (log2) de la phrase secrète : 256 Mio et une
	// demi-seconde environ. En lecture c'est un plafond : un fichier piégé ne
	// peut pas réclamer davantage.
	workFactor = 18
)

// caddyFolders est ce qu'on garde du dossier de Caddy ; le reste (verrous,
// identifiant de l'instance) est propre à la machine.
var caddyFolders = []string{"certificates", "acme", "pki"}

// pairDelay est l'attente entre deux lectures d'un certificat et d'une clé
// dépareillés ; réglable par les tests.
var pairDelay = time.Second

// Manifest décrit une sauvegarde.
type Manifest struct {
	Format    int    `json:"format"`
	Version   string `json:"version"`   // version de Gatewarden qui l'a écrite
	CreatedAt int64  `json:"createdAt"` // secondes Unix
}

// TempDir est le dossier des fichiers de passage, vidé au démarrage.
func TempDir(dataDir string) string { return filepath.Join(dataDir, "tmp") }

// limited écrit au plus left octets, puis échoue avec ErrTooLarge.
type limited struct {
	w    io.Writer
	left int64
}

// Write écrit sans dépasser la limite.
func (l *limited) Write(p []byte) (int, error) {
	if l.left -= int64(len(p)); l.left < 0 {
		return 0, ErrTooLarge
	}
	return l.w.Write(p)
}

// Write écrit dans w la sauvegarde chiffrée de la base s et du dossier dataDir.
// ErrTooLarge : elle dépasserait ce qu'une restauration accepte. En cas d'erreur,
// w peut avoir reçu un début de fichier.
func Write(ctx context.Context, w io.Writer, s *store.Store, dataDir, version, passphrase string, now time.Time) (err error) {
	if err := os.MkdirAll(TempDir(dataDir), 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(TempDir(dataDir), "backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	database := filepath.Join(tmp, databaseName)
	if err := s.CopyTo(ctx, database); err != nil {
		return err
	}

	to, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return err
	}
	to.SetWorkFactor(workFactor)
	encrypted, err := age.Encrypt(&limited{w, MaxFile}, to)
	if err != nil {
		return err
	}
	compressed := gzip.NewWriter(encrypted)
	archive := tar.NewWriter(&limited{compressed, maxExtracted})

	manifest, err := json.Marshal(Manifest{Format: format, Version: version, CreatedAt: now.Unix()})
	if err != nil {
		return err
	}
	if err := add(archive, manifestName, manifest, now); err != nil {
		return err
	}
	data, err := os.ReadFile(database)
	if err != nil {
		return err
	}
	if err := add(archive, databaseName, data, now); err != nil {
		return err
	}
	for _, folder := range caddyFolders {
		if err := addTree(ctx, archive, filepath.Join(dataDir, caddyName), folder, now); err != nil {
			return err
		}
	}
	for _, c := range []io.Closer{archive, compressed, encrypted} { // du contenu vers l'enveloppe
		if err := c.Close(); err != nil {
			return err
		}
	}
	return nil
}

// add ajoute un fichier à l'archive.
func add(archive *tar.Writer, name string, data []byte, now time.Time) error {
	err := archive.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: now})
	if err != nil {
		return err
	}
	_, err = archive.Write(data)
	return err
}

// addTree ajoute les fichiers du dossier folder de root, sous caddy/. Caddy peut
// écrire en même temps : un certificat est lu avec sa clé, et un fichier disparu
// est ignoré.
func addTree(ctx context.Context, archive *tar.Writer, root, folder string, now time.Time) error {
	return filepath.WalkDir(filepath.Join(root, folder), func(name string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // dossier jamais créé, ou renouvellement en cours
		}
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		relative, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		relative = path.Join(caddyName, filepath.ToSlash(relative))
		base, isCert := strings.CutSuffix(name, ".crt")
		if !isCert {
			if key, isKey := strings.CutSuffix(name, ".key"); isKey && exists(key+".crt") {
				return nil // ajoutée avec son certificat
			}
			data, err := os.ReadFile(name)
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			return add(archive, relative, data, now)
		}
		cert, key, ok, err := readPair(ctx, base)
		if err != nil {
			return err
		}
		if !ok {
			// Refuser la sauvegarde la rendrait impossible tant que ce fichier
			// existe. Sans la paire, Caddy obtiendra un nouveau certificat.
			log.Printf("sauvegarde : %s laissé de côté, certificat et clé dépareillés", relative)
			return nil
		}
		if err := add(archive, relative, cert, now); err != nil {
			return err
		}
		return add(archive, strings.TrimSuffix(relative, ".crt")+".key", key, now)
	})
}

// exists dit si un fichier existe.
func exists(name string) bool {
	_, err := os.Lstat(name)
	return err == nil
}

// readPair lit base.crt et base.key ; ok est faux s'ils ne vont pas ensemble
// après trois lectures. Une seule tombe au milieu d'un renouvellement.
func readPair(ctx context.Context, base string) (cert, key []byte, ok bool, err error) {
	for try := range 3 {
		if try > 0 {
			select {
			case <-ctx.Done():
				return nil, nil, false, ctx.Err()
			case <-time.After(pairDelay):
			}
		}
		var err1, err2 error
		cert, err1 = os.ReadFile(base + ".crt")
		key, err2 = os.ReadFile(base + ".key")
		for _, err := range []error{err1, err2} {
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, nil, false, err
			}
		}
		if _, err := tls.X509KeyPair(cert, key); err == nil {
			return cert, key, true, nil
		}
	}
	return nil, nil, false, nil
}
