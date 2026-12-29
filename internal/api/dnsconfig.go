package api

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"gatewarden/internal/caddycfg"
	"gatewarden/internal/certs"
	"gatewarden/internal/dnsprovider"
	"gatewarden/internal/store"
)

// optionsWith complète les options de génération avec les comptes DNS, les
// certificats importés et les adresses jamais bannies : les
// réglages saisis comme fichiers sont écrits sur disque et remplacés par leur
// chemin, et les secrets sont confiés au masque avant que Caddy les voie.
func (s *Service) optionsWith(state store.Snapshot) (caddycfg.Options, error) {
	o := s.options
	o.DNSAccounts = map[int64]caddycfg.DNSAccount{}
	for _, a := range state.Accounts {
		provider, _ := dnsprovider.Find(a.Provider)
		settings := maps.Clone(a.Settings)
		for _, f := range provider.Fields {
			v := settings[f.Key]
			if f.Secret {
				s.Secrets.Add(v)
			}
			if f.File && v != "" {
				// Revérifié ici : la base a pu être écrite par une version qui
				// acceptait tout.
				key, ok := dnsprovider.ServiceAccountKey(v)
				if !ok {
					return o, fmt.Errorf("compte DNS %q : clé de compte de service non valide", a.Name)
				}
				v = key
				path, err := writeSecretFile(filepath.Join(o.DataDir, "dns"), fmt.Sprintf("%d-%s", a.ID, f.Key), v)
				if err != nil {
					return o, err
				}
				settings[f.Key] = path
			}
		}
		o.DNSAccounts[a.ID] = caddycfg.DNSAccount{Provider: a.Provider, Settings: settings}
	}
	for _, a := range state.Allowed {
		o.Allowed = append(o.Allowed, a.Address)
	}
	o.Certificates = map[int64]caddycfg.Certificate{}
	for _, c := range state.Certificates {
		s.Secrets.Add(c.KeyPEM)
		// Un journal est masqué ligne par ligne : chaque ligne de la clé compte.
		for _, line := range strings.Split(c.KeyPEM, "\n") {
			if len(line) >= 16 && !strings.HasPrefix(line, "-----") {
				s.Secrets.Add(line)
			}
		}
		p, err := certs.Describe(c.CertPEM)
		if err != nil {
			return o, fmt.Errorf("certificat importé %q : %w", c.Name, err)
		}
		o.Certificates[c.ID] = caddycfg.Certificate{CertPEM: c.CertPEM, KeyPEM: c.KeyPEM, Names: p.Names}
	}
	return o, nil
}

// pruneSecretFiles supprime les fichiers de réglages que les comptes de o ne
// désignent plus. À appeler une fois la configuration chargée et la base validée :
// avant, l'ancienne configuration pourrait encore s'en servir.
func pruneSecretFiles(o caddycfg.Options) {
	used := map[string]bool{}
	for _, a := range o.DNSAccounts {
		for _, v := range a.Settings {
			used[v] = true
		}
	}
	files, _ := filepath.Glob(filepath.Join(o.DataDir, "dns", "*.json")) // motif fixe : pas d'erreur
	for _, f := range files {
		if !used[f] {
			if err := os.Remove(f); err != nil {
				log.Printf("ancienne clé non supprimée : %v", err)
			}
		}
	}
}

// writeSecretFile écrit content dans un fichier privé. Le nom dépend du contenu :
// un changement annulé n'écrase pas le fichier encore utilisé.
func writeSecretFile(dir, prefix, content string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(content))
	path := filepath.Join(dir, prefix+"-"+hex.EncodeToString(sum[:8])+".json")
	return path, os.WriteFile(path, []byte(content), 0o600)
}
