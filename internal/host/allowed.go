package host

import (
	"net/netip"
	"strings"
	"unicode/utf8"
)

// Bornes d'une exception. Une plage plus large désarmerait CrowdSec pour une bonne partie
// d'Internet.
const (
	minBits4, minBits6 = 8, 16
	maxNote            = 100
)

// AllowedAddress est une adresse, ou une plage, que CrowdSec ne refuse jamais.
type AllowedAddress struct {
	ID      int64  `json:"id"`
	Address string `json:"address"`
	Note    string `json:"note"` // commentaire libre
}

// prefix lit une adresse ou une plage ; une adresse seule est une plage d'une adresse. Une
// zone (« %eth0 ») n'a de sens que sur une machine, et une plage d'adresses IPv4 écrites en
// IPv6 ne correspondrait à rien.
func prefix(s string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), a.Zone() == ""
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err == nil && !p.Addr().Is4In6()
}

// Normalize ramène l'adresse à sa forme habituelle, et une plage à son réseau. Une adresse
// illisible reste telle quelle, pour Validate.
func (a *AllowedAddress) Normalize() {
	a.Address, a.Note = strings.TrimSpace(a.Address), strings.TrimSpace(a.Note)
	if p, ok := prefix(a.Address); ok {
		a.Address = p.String()
		if p.IsSingleIP() {
			a.Address = p.Addr().String()
		}
	}
}

// Validate renvoie les champs refusés.
func (a AllowedAddress) Validate() (errs []FieldError) {
	p, ok := prefix(a.Address)
	switch {
	case !ok:
		errs = append(errs, FieldError{"address", "invalid_ip"})
	case p.Addr().Is4() && p.Bits() < minBits4, p.Addr().Is6() && p.Bits() < minBits6:
		errs = append(errs, FieldError{"address", "range_too_wide"})
	}
	if utf8.RuneCountInString(a.Note) > maxNote {
		errs = append(errs, FieldError{"note", "too_long"})
	}
	return errs
}

// Covers dit si a contient en entier s, une adresse ou une plage.
func (a AllowedAddress) Covers(s string) bool {
	outer, ok := prefix(a.Address)
	inner, valid := prefix(s)
	return ok && valid && outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}
