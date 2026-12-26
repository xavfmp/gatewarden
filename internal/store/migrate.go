package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// ErrTooNew : la base vient d'une version plus récente de Gatewarden.
var ErrTooNew = errors.New("schéma plus récent que ce programme")

// migrate applique les migrations manquantes, chacune dans sa transaction. La
// version du schéma (PRAGMA user_version) est le nombre de migrations appliquées.
// Avec keepCopy, une base existante est copiée avant d'être modifiée.
func migrate(db *sql.DB, path string, migrations fs.FS, keepCopy bool) error {
	names, err := fs.Glob(migrations, "*.sql") // triés par nom
	if err != nil {
		return err
	}
	var current int
	if err := db.QueryRow("PRAGMA user_version").Scan(&current); err != nil {
		return err
	}
	if current < 0 {
		return fmt.Errorf("version de base impossible : %d", current)
	}
	if current > len(names) {
		return fmt.Errorf("%w : version %d, ce programme connaît la version %d ; mettez Gatewarden à jour", ErrTooNew, current, len(names))
	}
	if current == len(names) {
		return nil
	}
	if current > 0 && keepCopy {
		backup := fmt.Sprintf("%s.v%d.bak", path, current)
		// VACUUM INTO refuse d'écraser ; une copie d'un essai précédent est périmée.
		if err := os.Remove(backup); err != nil && !os.IsNotExist(err) {
			return err
		}
		if _, err := db.Exec("VACUUM INTO ?", backup); err != nil {
			return fmt.Errorf("sauvegarde avant migration : %w", err)
		}
		if err := os.Chmod(backup, 0o600); err != nil {
			return err
		}
	}
	for i := current; i < len(names); i++ {
		script, err := fs.ReadFile(migrations, names[i])
		if err != nil {
			return err
		}
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err = tx.Exec(string(script)); err == nil {
			// PRAGMA n'accepte pas de paramètre ; i+1 est un entier interne.
			_, err = tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", i+1))
		}
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s : %w", names[i], err)
		}
	}
	return nil
}
