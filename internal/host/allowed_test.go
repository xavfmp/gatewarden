package host

import (
	"strings"
	"testing"
)

// TestAllowedAddress : une adresse ou une plage est ramenée à sa forme habituelle ; une plage
// si large qu'elle désarmerait CrowdSec est refusée.
func TestAllowedAddress(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7": "192.0.2.7", " 192.0.2.7 ": "192.0.2.7", "192.0.2.7/24": "192.0.2.0/24", "10.1.2.3/8": "10.0.0.0/8",
		"192.0.2.7/32": "192.0.2.7", "2001:DB8::1": "2001:db8::1", "2001:db8:1:2:3::/64": "2001:db8:1:2::/64",
		"2001:db8::1/128": "2001:db8::1", "::ffff:192.0.2.7": "192.0.2.7",
	} {
		a := AllowedAddress{Address: in, Note: " Maison "}
		a.Normalize()
		if errs := a.Validate(); len(errs) != 0 || a.Address != want || a.Note != "Maison" {
			t.Errorf("%q : %+v %v", in, a, errs)
		}
	}
	for in, code := range map[string]string{
		"": "invalid_ip", "maison.fr": "invalid_ip", "192.0.2": "invalid_ip", "fe80::1%eth0": "invalid_ip",
		"192.0.2.1/33": "invalid_ip", "::ffff:192.0.2.0/120": "invalid_ip",
		"0.0.0.0/0": "range_too_wide", "10.0.0.0/7": "range_too_wide", "::/0": "range_too_wide", "2000::/15": "range_too_wide",
	} {
		a := AllowedAddress{Address: in}
		a.Normalize()
		if errs := a.Validate(); len(errs) != 1 || errs[0] != (FieldError{"address", code}) {
			t.Errorf("%q : %v au lieu de %s", in, errs, code)
		}
	}
	long := AllowedAddress{Address: "192.0.2.1", Note: strings.Repeat("é", 101)}
	if errs := long.Validate(); len(errs) != 1 || errs[0].Field != "note" {
		t.Error(errs)
	}
}

// TestAllowedCovers : un bannissement n'est levé que si l'exception le contient en entier.
func TestAllowedCovers(t *testing.T) {
	a := AllowedAddress{Address: "192.0.2.0/24"}
	for s, want := range map[string]bool{"192.0.2.9": true, "192.0.2.0/25": true, "192.0.2.0/24": true, "192.0.0.0/16": false, "198.51.100.1": false, "2001:db8::1": false, "?": false} {
		if a.Covers(s) != want {
			t.Error(s)
		}
	}
	if one := (AllowedAddress{Address: "192.0.2.7"}); !one.Covers("192.0.2.7") || one.Covers("192.0.2.8") {
		t.Error("adresse seule")
	}
}
