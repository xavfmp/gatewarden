// Package caddylog découpe en lignes les journaux que Caddy écrit au fil de l'eau.
package caddylog

import (
	"bytes"
	"cmp"
)

// maxLine borne une ligne gardée en mémoire, sauf avis contraire.
const maxLine = 64 << 10

// Lines rassemble les morceaux écrits et appelle Line pour chaque ligne complète,
// sans son retour à la ligne. Son appelant la protège des accès simultanés.
type Lines struct {
	// Line reçoit une ligne, valable le temps de l'appel.
	Line func(line []byte)
	// TooLong, facultatif, reçoit le début d'une ligne trop longue, une fois ; la
	// suite de cette ligne est perdue.
	TooLong func(start []byte)
	// Max borne une ligne ; 64 Kio si 0.
	Max int

	partial []byte // début de ligne en attente de sa fin
	skip    bool   // la ligne en cours est trop longue
}

// Write découpe p.
func (l *Lines) Write(p []byte) {
	for {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			l.add(p)
			return
		}
		l.add(p[:i])
		if !l.skip {
			l.Line(l.partial)
		}
		l.partial, l.skip, p = l.partial[:0], false, p[i+1:]
	}
}

// add complète la ligne en cours, ou l'abandonne si elle devient trop longue.
func (l *Lines) add(p []byte) {
	if l.skip {
		return
	}
	limit := cmp.Or(l.Max, maxLine)
	if l.partial = append(l.partial, p...); len(l.partial) > limit {
		if l.TooLong != nil {
			l.TooLong(l.partial[:limit])
		}
		l.partial, l.skip = nil, true
	}
}
