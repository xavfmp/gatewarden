package autobackup

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
)

const (
	// FolderPath est le dossier du conteneur où monter un NAS ou un second disque.
	FolderPath = "/backups"
	mountInfo  = "/proc/self/mountinfo"
)

// folder range les copies dans un dossier monté.
type folder struct {
	dir    string
	mounts string // liste des montages
}

// stuck compte les appels abandonnés qui n'ont toujours pas rendu la main : un partage
// réseau figé bloque un appel système que rien n'interrompt.
var stuck atomic.Int32

// bounded exécute do, et l'abandonne quand ctx expire. Tant qu'un appel abandonné reste
// bloqué, aucun autre n'est tenté : ils s'accumuleraient.
func bounded(ctx context.Context, do func() error) error {
	if stuck.Load() > 0 {
		return &Error{Code: CodeTimeout}
	}
	done := make(chan error, 1)
	go func() { done <- do() }()
	select {
	case err := <-done:
		return failure(ctx, err)
	case <-ctx.Done():
		stuck.Add(1)
		go func() { <-done; stuck.Add(-1) }()
		return failure(ctx, ctx.Err())
	}
}

// ready vérifie que le dossier est bien monté : sinon les copies resteraient dans le
// conteneur, et disparaîtraient avec lui.
func (f *folder) ready() error {
	data, err := os.ReadFile(f.mounts)
	if err != nil {
		return err
	}
	if !mountedOn(string(data), f.dir) {
		return &Error{Code: CodeUnmounted}
	}
	return nil
}

// mountedOn dit si dir est un point de montage d'après mountinfo (voir proc(5)) : c'est le
// cinquième champ, où espace, tabulation, fin de ligne et barre inverse sont en octal.
func mountedOn(mountinfo, dir string) bool {
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for line := range strings.Lines(mountinfo) {
		if fields := strings.Fields(line); len(fields) > 4 && unescape.Replace(fields[4]) == dir {
			return true
		}
	}
	return false
}

// Put écrit sous un nom provisoire, puis renomme.
func (f *folder) Put(ctx context.Context, name string, r io.ReadSeeker, _ int64) error {
	return bounded(ctx, func() error {
		if err := f.ready(); err != nil {
			return err
		}
		final := filepath.Join(f.dir, name)
		tmp := final + unfinished
		err := writeFile(tmp, r)
		if err == nil {
			err = ctx.Err() // abandonné entre-temps
		}
		if err == nil {
			err = os.Rename(tmp, final)
		}
		if err != nil {
			os.Remove(tmp)
			return err
		}
		// Certains partages refusent la synchronisation d'un dossier : le fichier, lui,
		// l'est déjà.
		if d, err := os.Open(f.dir); err == nil {
			d.Sync()
			d.Close()
		}
		return nil
	})
}

// writeFile écrit r dans name, jusque sur le disque. Le dossier est partagé : un lien posé
// là par une autre machine ferait écraser un fichier de Gatewarden. Il est effacé, et
// O_EXCL refuse d'en suivre un nouveau.
func writeFile(name string, r io.Reader) error {
	if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	w, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, r)
	if err == nil {
		err = w.Sync()
	}
	return errors.Join(err, w.Close())
}

// List renvoie les fichiers du dossier, sans ses sous-dossiers.
func (f *folder) List(ctx context.Context) ([]File, error) {
	var list []File
	err := bounded(ctx, func() error {
		if err := f.ready(); err != nil {
			return err
		}
		entries, err := os.ReadDir(f.dir)
		if err != nil {
			return err
		}
		var found []File
		for _, e := range entries {
			if !e.Type().IsRegular() || !strings.HasPrefix(e.Name(), prefix) {
				continue
			}
			info, err := e.Info()
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			found = append(found, File{e.Name(), info.Size()})
		}
		if ctx.Err() == nil {
			list = found
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}

// Get lit une copie.
func (f *folder) Get(ctx context.Context, name string, w io.Writer) error {
	return bounded(ctx, func() error {
		if err := f.ready(); err != nil {
			return err
		}
		root, err := os.OpenRoot(f.dir) // ne suit pas un lien hors du dossier
		if err != nil {
			return err
		}
		defer root.Close()
		// Sans attendre : un tube posé là par une autre machine bloquerait l'ouverture.
		r, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer r.Close()
		if info, err := r.Stat(); err != nil || !info.Mode().IsRegular() {
			return errors.Join(err, fs.ErrNotExist)
		}
		return copyFile(w, r)
	})
}

// Delete efface une copie.
func (f *folder) Delete(ctx context.Context, name string) error {
	return bounded(ctx, func() error {
		if err := f.ready(); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(f.dir, name)); !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	})
}
