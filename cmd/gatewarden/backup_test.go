package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"gatewarden/internal/backup"
)

// TestBackupCommand : la phrase est lue sur l'entrée, le fichier sort seul sur la
// sortie, serveur en marche.
func TestBackupCommand(t *testing.T) {
	db, env := account(t)
	var out, notes bytes.Buffer
	if err := runBackup(nil, strings.NewReader("une phrase secrète\r\n"), &out, &notes, env); err != nil {
		t.Fatal(err)
	}
	to := t.TempDir()
	if _, err := backup.Extract(&out, "une phrase secrète", to); err != nil {
		t.Fatal(err)
	}
	if files, _ := filepath.Glob(filepath.Join(to, "gatewarden.db")); len(files) != 1 {
		t.Fatal("base absente")
	}
	if strings.Contains(notes.String(), "phrase secrète\"") {
		t.Fatal(notes.String())
	}
	if entries, _ := db.ListAudit(t.Context(), 1); len(entries) != 1 || entries[0].Action != "backup.create" || entries[0].User != "console" {
		t.Fatal(entries)
	}
}

// TestBackupCommandRefused : phrase courte, argument en trop, base absente ; rien
// ne sort.
func TestBackupCommandRefused(t *testing.T) {
	_, env := account(t)
	empty := t.TempDir()
	for name, try := range map[string]struct {
		args  []string
		input string
		env   func(string) string
	}{
		"phrase courte": {nil, "courte\n", env},
		"sans phrase":   {nil, "", env},
		"argument":      {[]string{"x"}, "une phrase secrète\n", env},
		"sans base":     {nil, "une phrase secrète\n", func(string) string { return empty }},
	} {
		var out bytes.Buffer
		if err := runBackup(try.args, strings.NewReader(try.input), &out, &bytes.Buffer{}, try.env); err == nil || out.Len() > 0 {
			t.Errorf("%s : %v, %d octets", name, err, out.Len())
		}
	}
}

// TestServeRestarts : serve relance le serveur quand il le demande, et s'arrête
// sur une fin normale, une erreur ou un signal reçu pendant le redémarrage.
func TestServeRestarts(t *testing.T) {
	failure := errors.New("panne")
	for name, try := range map[string]struct {
		results []bool
		err     error
		cancel  bool
		runs    int
	}{
		"redémarre deux fois": {[]bool{true, true, false}, nil, false, 3},
		"erreur":              {[]bool{true}, failure, false, 1},
		"signal":              {[]bool{true, true}, nil, true, 1},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		runs := 0
		err := serve(ctx, func(context.Context) (bool, error) {
			again := try.results[runs]
			runs++
			if try.cancel {
				cancel()
			}
			return again, try.err
		})
		cancel()
		if runs != try.runs || err != try.err {
			t.Errorf("%s : %d lancements, %v", name, runs, err)
		}
	}
}
