package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"gatewarden/internal/store"
)

// Une restauration a deux temps. Stage prépare et vérifie tout dans restore/new,
// Gatewarden en marche ; Apply, au démarrage suivant, base fermée, n'a plus que
// des renommages à faire. Deux marqueurs disent où l'on en est :
//
//	restore/ready     la préparation est complète
//	restore/swapping  la mise en place a commencé ; à reprendre si elle est coupée
const (
	stagingName  = "restore"
	readyName    = "ready"
	swappingName = "swapping"
	// PreviousName est le dossier qui garde l'état d'avant la dernière restauration.
	PreviousName = "before-restore"
)

// moved est appelé après chaque étape de la mise en place ; les tests y simulent
// une coupure.
var moved = func() {}

// Stage prépare la restauration de la sauvegarde r dans dataDir : extraction,
// migration, vérification, et entrée d'audit au nom de user. Rien d'actif n'est
// modifié ; en cas d'erreur, la préparation est effacée.
func Stage(ctx context.Context, r io.Reader, passphrase, dataDir, user string, now time.Time) (err error) {
	staging := filepath.Join(dataDir, stagingName)
	if err := os.RemoveAll(staging); err != nil {
		return err
	}
	fresh := filepath.Join(staging, "new")
	if err := os.MkdirAll(fresh, 0o700); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(staging)
		}
	}()
	m, err := Extract(r, passphrase, fresh)
	if err != nil {
		return err
	}
	if err := prepareDatabase(ctx, filepath.Join(fresh, databaseName), user, m, now); err != nil {
		return err
	}
	if err := syncTree(staging); err != nil {
		return err
	}
	ready := filepath.Join(staging, readyName)
	if err := os.WriteFile(ready, nil, 0o600); err != nil {
		return err
	}
	return syncTree(staging)
}

// unusable range err parmi les sauvegardes illisibles, sauf si la machine est en
// cause : un disque plein ne rend pas le fichier mauvais.
func unusable(err error) error {
	if store.MachineError(err) {
		return err
	}
	return invalid(err)
}

// prepareDatabase migre et vérifie la base restaurée, et y note la restauration.
func prepareDatabase(ctx context.Context, path, user string, m Manifest, now time.Time) error {
	db, err := store.Open(path)
	if errors.Is(err, store.ErrTooNew) {
		return ErrTooNew
	}
	if err != nil {
		return unusable(err)
	}
	defer db.Close() // sans effet après la fermeture vérifiée ci-dessous
	if err := db.Check(ctx); err != nil {
		return unusable(err)
	}
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		// Déjà absentes d'une sauvegarde de Gatewarden ; aucune ne doit revenir.
		if err := store.ClearSessions(tx); err != nil {
			return err
		}
		if err := store.NewInstallation(tx); err != nil {
			return err
		}
		return store.AddAudit(tx, now, user, "backup.restore", time.Unix(m.CreatedAt, 0).UTC().Format("2006-01-02 15:04 UTC"), m.Version)
	})
	if err != nil {
		return err
	}
	if err := db.Close(); err != nil {
		return err
	}
	// La fermeture vide le journal dans la base ; seul ce fichier est mis en place.
	if info, err := os.Stat(path + "-wal"); err == nil && info.Size() > 0 {
		return fmt.Errorf("journal non vidé : %s", path)
	}
	return nil
}

// Apply met en place une restauration préparée et dit s'il y en avait une. À
// appeler avant d'ouvrir la base et de lancer Caddy. Interrompu, il reprend au
// démarrage suivant ; une préparation incomplète est effacée.
func Apply(dataDir string) (bool, error) {
	staging := filepath.Join(dataDir, stagingName)
	previous := filepath.Join(dataDir, PreviousName)
	ready, swapping := filepath.Join(staging, readyName), filepath.Join(staging, swappingName)
	if !exists(swapping) {
		if !exists(ready) {
			return false, os.RemoveAll(staging)
		}
		// Vidé avant le premier déplacement, et plus jamais ensuite : une reprise
		// ne doit pas effacer l'état qu'elle vient d'y ranger.
		if err := os.RemoveAll(previous); err != nil {
			return false, err
		}
		if err := rename(ready, swapping); err != nil {
			return false, err
		}
	}
	if err := os.MkdirAll(previous, 0o700); err != nil {
		return false, err
	}
	// Les journaux partent avant la base : SQLite rejouerait un ancien journal
	// sur la nouvelle. Tant que new/ contient un élément, celui qui est en place
	// est l'ancien.
	for _, step := range []struct {
		name string
		old  []string
	}{
		{databaseName, []string{databaseName + "-wal", databaseName + "-shm", databaseName}},
		{caddyName, []string{caddyName}},
	} {
		fresh := filepath.Join(staging, "new", step.name)
		if !exists(fresh) {
			continue
		}
		for _, name := range step.old {
			if err := rename(filepath.Join(dataDir, name), filepath.Join(previous, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return false, err
			}
		}
		if err := rename(fresh, filepath.Join(dataDir, step.name)); err != nil {
			return false, err
		}
	}
	return true, os.RemoveAll(staging)
}

// rename déplace from vers to, durablement.
func rename(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	for _, dir := range []string{filepath.Dir(from), filepath.Dir(to)} {
		if err := syncPath(dir); err != nil {
			return err
		}
	}
	moved()
	return nil
}

// syncTree écrit réellement sur le disque dir et tout son contenu.
func syncTree(dir string) error {
	return filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return syncPath(path)
	})
}

// syncPath écrit réellement sur le disque un fichier ou un dossier.
func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
