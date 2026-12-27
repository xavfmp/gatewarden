// Package geoip donne le pays d'une adresse, d'après la base DB-IP Lite livrée dans le
// binaire. Rien ne sort de la machine : aucune adresse n'est envoyée à un service.
//
// La base est refaite à chaque version par scripts/countries.sh ; Updater peut aussi la
// remplacer chaque mois. Le pays est celui que
// déclare l'opérateur du réseau : un VPN ou un hébergeur montre le sien.
package geoip

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed countries.bin.gz
var embedded []byte

// magic ouvre le fichier : une autre forme demanderait un autre nom.
const magic = "GWC2"

// maxNetworks borne ce qu'un fichier abîmé ferait allouer.
// Fin 2026, DB-IP en compte moins de 400 000 par version.
const maxNetworks = 1_500_000

// family sont les réseaux d'une version d'IP. Le réseau i va de starts[i] à
// starts[i+1] exclu ; countries[i] est son pays dans DB.codes. Une adresse IPv6 est
// réduite à ses 64 premiers bits : un abonné reçoit au moins cela.
type family struct {
	starts    []uint64
	countries []byte
}

// DB est une base de pays.
type DB struct {
	Month  string   // des données, « 2026-12 »
	codes  []string // le premier, vide, veut dire inconnu
	v4, v6 family
}

// shipped lit la base livrée, à la première demande : environ 6 Mio de mémoire.
var shipped = sync.OnceValue(func() *DB {
	db, err := Read(bytes.NewReader(embedded))
	if err != nil {
		return &DB{} // exclu par TestEmbedded ; sans pays, tout le reste marche
	}
	return db
})

// downloaded est la base reçue de DB-IP depuis (voir Updater) ; nil : aucune plus récente.
var downloaded atomic.Pointer[DB]

// current est la base à utiliser.
func current() *DB {
	if db := downloaded.Load(); db != nil {
		return db
	}
	return shipped()
}

// Country renvoie le code à deux lettres du pays d'une adresse ou d'un réseau, ou "" si
// on ne le connaît pas : réseau local, adresse réservée ou texte illisible.
func Country(ip string) string { return current().Country(ip) }

// Codes renvoie les pays que la base connaît, par ordre alphabétique.
func Codes() []string { return current().Codes() }

// Codes renvoie les pays de la base, par ordre alphabétique.
func (db *DB) Codes() []string {
	out := []string{}
	for _, code := range db.codes {
		if code != "" {
			out = append(out, code)
		}
	}
	slices.Sort(out)
	return out
}

// Country renvoie le pays d'une adresse ou d'un réseau, ou "".
func (db *DB) Country(ip string) string {
	ip, _, _ = strings.Cut(ip, "/")
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return ""
	}
	f := &db.v6
	if a.Is4() {
		f = &db.v4
	}
	n := number(a)
	i := sort.Search(len(f.starts), func(i int) bool { return f.starts[i] > n }) - 1
	if i < 0 {
		return ""
	}
	return db.codes[f.countries[i]]
}

// number range une adresse : sa valeur en IPv4, ses 64 premiers bits en IPv6.
func number(a netip.Addr) uint64 {
	if a.Is4() {
		b := a.As4()
		return uint64(binary.BigEndian.Uint32(b[:]))
	}
	b := a.As16()
	return binary.BigEndian.Uint64(b[:8])
}

// add ajoute les adresses de from à to, comprises. next est la première adresse pas
// encore décrite ; add renvoie la suivante. Les trous n'ont pas de pays.
func (f *family) add(next, from, to uint64, country byte) uint64 {
	if from > next {
		f.mark(next, 0)
	}
	f.mark(from, country)
	return to + 1
}

// mark fait commencer country à start ; deux réseaux voisins du même pays n'en font qu'un.
func (f *family) mark(start uint64, country byte) {
	if n := len(f.countries); n > 0 && f.countries[n-1] == country {
		return
	}
	f.starts, f.countries = append(f.starts, start), append(f.countries, country)
}

// maxRow est la longueur permise d'une ligne : deux adresses et un pays en font moins de 100.
const maxRow = 1024

// Build traduit le fichier CSV de DB-IP (première adresse, dernière, pays), trié, vers la
// forme livrée ; month est le mois des données. Une ligne inattendue est une erreur.
func Build(month string, in io.Reader, out io.Writer) error {
	if _, err := time.Parse("2006-01", month); err != nil {
		return err
	}
	db := DB{Month: month, codes: []string{""}}
	index := map[string]byte{"ZZ": 0}
	var next [2]uint64
	lines := bufio.NewScanner(in)
	lines.Buffer(nil, maxRow)
	for lines.Scan() {
		if lines.Text() == "" {
			continue
		}
		// Aucune valeur ne contient de virgule ni de guillemet.
		row := strings.Split(strings.ReplaceAll(lines.Text(), `"`, ""), ",")
		if len(row) != 3 {
			return fmt.Errorf("ligne inattendue : %q", lines.Text())
		}
		if len(db.v4.starts) > maxNetworks || len(db.v6.starts) > maxNetworks {
			return errors.New("trop de réseaux")
		}
		from, err1 := netip.ParseAddr(row[0])
		to, err2 := netip.ParseAddr(row[1])
		code := strings.Clone(row[2])
		if err := errors.Join(err1, err2); err != nil {
			return err
		}
		if from.Is4() != to.Is4() || to.Less(from) || len(code) != 2 || strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
			return fmt.Errorf("ligne inattendue : %s", strings.Join(row, ","))
		}
		country, known := index[code]
		if !known {
			if len(db.codes) > 255 {
				return errors.New("plus de 255 pays")
			}
			country = byte(len(db.codes))
			index[code], db.codes = country, append(db.codes, code)
		}
		f, n, first, last := &db.v4, &next[0], number(from), number(to)
		if !from.Is4() {
			f, n = &db.v6, &next[1]
			// Deux réseaux peuvent partager les mêmes 64 bits : le premier l'emporte.
			if first < *n {
				if last < *n {
					continue
				}
				first = *n
			}
		}
		if first < *n {
			return fmt.Errorf("réseaux en désordre : %s", strings.Join(row, ","))
		}
		*n = f.add(*n, first, last, country)
	}
	if err := lines.Err(); err != nil {
		return err
	}
	if len(db.v4.starts) == 0 {
		return errors.New("fichier vide")
	}
	db.v4.mark(next[0], 0)
	if next[1] != 0 {
		db.v6.mark(next[1], 0)
	}
	return db.write(out)
}

// write écrit la base, compressée : le mois, les pays, puis pour chaque version d'IP le nombre de
// réseaux, l'écart entre leurs débuts et leurs pays.
func (db *DB) write(out io.Writer) error {
	b := []byte(magic + db.Month)
	b = append(b, byte(len(db.codes)-1))
	b = append(b, strings.Join(db.codes, "")...)
	for _, f := range []family{db.v4, db.v6} {
		b = binary.AppendUvarint(b, uint64(len(f.starts)))
		last := uint64(0)
		for _, s := range f.starts {
			b = binary.AppendUvarint(b, s-last)
			last = s
		}
		b = append(b, f.countries...)
	}
	z, _ := gzip.NewWriterLevel(out, gzip.BestCompression)
	_, err := z.Write(b)
	return errors.Join(err, z.Close())
}

// Read lit une base écrite par Build.
func Read(in io.Reader) (*DB, error) {
	z, err := gzip.NewReader(in)
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(z)
	head := make([]byte, len(magic)+len("2006-01")+1)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	if string(head[:len(magic)]) != magic {
		return nil, errors.New("base de pays d'une autre forme")
	}
	db := &DB{Month: string(head[len(magic) : len(head)-1]), codes: []string{""}}
	names := make([]byte, 2*int(head[len(head)-1]))
	if _, err := io.ReadFull(r, names); err != nil {
		return nil, err
	}
	for i := 0; i < len(names); i += 2 {
		db.codes = append(db.codes, string(names[i:i+2]))
	}
	for _, f := range []*family{&db.v4, &db.v6} {
		n, err := binary.ReadUvarint(r)
		if err != nil || n > maxNetworks {
			return nil, errors.Join(errors.New("base de pays abîmée"), err)
		}
		f.starts, f.countries = make([]uint64, n), make([]byte, n)
		last := uint64(0)
		for i := range f.starts {
			gap, err := binary.ReadUvarint(r)
			if err != nil {
				return nil, err
			}
			last += gap
			f.starts[i] = last
		}
		if _, err := io.ReadFull(r, f.countries); err != nil {
			return nil, err
		}
		for _, c := range f.countries {
			if int(c) >= len(db.codes) {
				return nil, errors.New("base de pays abîmée")
			}
		}
	}
	_, err = io.Copy(io.Discard, r) // vérifie la somme de contrôle
	return db, err
}
