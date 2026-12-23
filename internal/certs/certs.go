// Package certs dit où en sont les certificats : ce que Caddy a écrit sur le
// disque, et les obtentions qu'il a déclarées en échec.
package certs

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Info décrit un certificat présent sur le disque.
type Info struct {
	NotBefore time.Time
	NotAfter  time.Time
	Issuer    string
	Written   time.Time // date du fichier : dernière obtention réussie
}

// internalIssuer est le dossier de l'autorité interne de Caddy.
const internalIssuer = "local"

// Read renvoie le certificat de domain sous dir, le dossier « certificates » de
// Caddy (un sous-dossier par émetteur). internal choisit l'autorité interne,
// sinon les autres ; parmi elles, le certificat qui dure le plus. domain doit
// avoir passé host.Validate.
func Read(dir, domain string, internal bool) (Info, bool) {
	// Nom de fichier donné par Caddy. La vérification empêche de sortir de dir.
	name := strings.Replace(domain, "*", "wildcard_", 1)
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return Info{}, false
	}
	issuers, err := os.ReadDir(dir)
	if err != nil {
		return Info{}, false
	}
	var best Info
	found := false
	for _, issuer := range issuers {
		if (issuer.Name() == internalIssuer) != internal {
			continue
		}
		info, ok := readFile(filepath.Join(dir, issuer.Name(), name, name+".crt"))
		if ok && (!found || info.NotAfter.After(best.NotAfter)) {
			best, found = info, true
		}
	}
	return best, found
}

// readFile lit le premier certificat d'un fichier PEM.
func readFile(path string) (Info, bool) {
	stat, err := os.Stat(path)
	if err != nil {
		return Info{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Info{}, false
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return Info{}, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return Info{}, false
	}
	return Info{NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, Issuer: cert.Issuer.CommonName, Written: stat.ModTime()}, true
}
