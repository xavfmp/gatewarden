package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"filippo.io/age"

	"gatewarden/internal/store"
)

// Raisons de refuser une sauvegarde. Les autres erreurs viennent de la machine
// (disque plein, par exemple).
var (
	ErrPassphrase = errors.New("phrase secrète incorrecte")
	ErrInvalid    = errors.New("sauvegarde illisible ou abîmée")
	ErrTooNew     = errors.New("sauvegarde d'une version plus récente")
	ErrTooLarge   = errors.New("sauvegarde trop volumineuse")
)

// Tailles maximales d'une sauvegarde, chiffrée et décompressée, valables à
// l'écriture comme à la lecture ; réglables par les tests. L'interface connaît la
// première (web/src/lib/backup.ts).
var (
	MaxFile      int64 = 64 << 20
	maxExtracted int64 = 512 << 20
)

// bounded lit au plus left octets, puis échoue : une petite archive peut se
// décompresser en un contenu énorme.
type bounded struct {
	r    io.Reader
	left int64
}

// Read lit sans dépasser la borne.
func (b *bounded) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, ErrTooLarge
	}
	n, err := b.r.Read(p[:min(int64(len(p)), b.left)])
	b.left -= int64(n)
	return n, err
}

// invalid range err parmi les sauvegardes illisibles.
func invalid(err error) error { return fmt.Errorf("%w : %w", ErrInvalid, err) }

// Extract déchiffre la sauvegarde r dans dir, dossier existant et vide. Tout est
// lu jusqu'au bout avant de réussir : une troncature n'apparaît qu'à la fin. En
// cas d'erreur, dir peut contenir une partie des fichiers.
func Extract(r io.Reader, passphrase, dir string) (Manifest, error) {
	var m Manifest
	identity, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return m, ErrPassphrase // vide
	}
	identity.SetMaxWorkFactor(workFactor)
	decrypted, err := age.Decrypt(r, identity)
	if errors.Is(err, age.ErrIncorrectIdentity) {
		return m, ErrPassphrase
	}
	if err != nil {
		return m, invalid(err)
	}
	unzipped, err := gzip.NewReader(decrypted)
	if err != nil {
		return m, invalid(err)
	}
	content := &bounded{unzipped, maxExtracted}
	root, err := os.OpenRoot(dir) // aucune écriture possible hors de dir
	if err != nil {
		return m, err
	}
	defer root.Close()
	if err := root.Mkdir(caddyName, 0o700); err != nil {
		return m, err
	}

	archive := tar.NewReader(content)
	for first := true; ; first = false {
		h, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return m, invalid(err)
		}
		if first {
			if h.Name != manifestName {
				return m, invalid(errors.New("manifeste absent"))
			}
			if err := json.NewDecoder(io.LimitReader(archive, 64<<10)).Decode(&m); err != nil {
				return m, invalid(err)
			}
			if m.Format > format {
				return m, ErrTooNew
			}
			if m.Format < 1 {
				return m, invalid(errors.New("format inconnu"))
			}
			continue
		}
		expected := h.Name == databaseName || strings.HasPrefix(h.Name, caddyName+"/")
		if h.Typeflag != tar.TypeReg || !expected || h.Name != path.Clean(h.Name) || !filepath.IsLocal(h.Name) {
			return m, invalid(fmt.Errorf("entrée %q inattendue", h.Name))
		}
		if err := extractFile(root, h.Name, archive); err != nil {
			return m, err
		}
	}
	// La fin de l'archive précède celle du chiffrement : lire le reste vérifie
	// l'une et l'autre.
	if _, err := io.Copy(io.Discard, content); err != nil {
		return m, invalid(err)
	}
	if _, err := io.Copy(io.Discard, decrypted); err != nil {
		return m, invalid(err)
	}
	if _, err := root.Stat(databaseName); err != nil {
		return m, invalid(errors.New("base absente"))
	}
	return m, nil
}

// Verify relit la sauvegarde r comme le ferait une restauration : tout est déchiffré, et la
// base vérifiée. Rien n'en reste.
func Verify(ctx context.Context, r io.Reader, passphrase, dataDir string) error {
	dir, err := os.MkdirTemp(TempDir(dataDir), "verify-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if _, err := Extract(r, passphrase, dir); err != nil {
		return err
	}
	db, err := store.Open(filepath.Join(dir, databaseName))
	if err != nil {
		return unusable(err)
	}
	defer db.Close()
	if err := db.Check(ctx); err != nil {
		return unusable(err)
	}
	return nil
}

// extractFile écrit une entrée dans un nouveau fichier privé de root.
func extractFile(root *os.Root, name string, r io.Reader) error {
	if err := root.MkdirAll(path.Dir(name), 0o700); err != nil {
		return err
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return invalid(err) // deux entrées du même nom
	}
	if err != nil {
		return err
	}
	src := &source{r: r}
	_, err = io.Copy(f, src)
	if err := errors.Join(err, f.Close()); err != nil {
		if src.failed {
			return invalid(err)
		}
		return err
	}
	return nil
}

// source retient si la lecture a échoué, pour distinguer un fichier abîmé d'un
// disque plein.
type source struct {
	r      io.Reader
	failed bool
}

// Read relaie la lecture.
func (s *source) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && err != io.EOF {
		s.failed = true
	}
	return n, err
}
