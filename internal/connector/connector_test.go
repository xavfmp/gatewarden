package connector

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// TestValidation : le nom, et l'adresse publique sous toutes ses formes.
func TestValidation(t *testing.T) {
	for name, code := range map[string]string{" maison ": "", " ": "required", strings.Repeat("x", 101): "invalid", "a\nservices:": "invalid", "a\u2028services:": "invalid", "a\u200bb": "invalid"} {
		c := Connector{Name: name}
		c.Normalize()
		errs := c.Validate()
		if code == "" && errs != nil || code != "" && (len(errs) != 1 || errs[0].Code != code) {
			t.Errorf("%q : %v", name, errs)
		}
	}
	for in, want := range map[string]string{
		" VPN.Exemple.fr ": "vpn.exemple.fr:51820", "vpn.exemple.fr:443": "vpn.exemple.fr:443", "192.168.1.2": "192.168.1.2:51820",
		"2001:db8::1": "[2001:db8::1]:51820", "[2001:db8::1]:7": "[2001:db8::1]:7", "[2001:db8::1]": "[2001:db8::1]:51820",
		"": "", "localhost": "", "127.0.0.1": "", "0.0.0.0:1": "", "[::1]:5": "", "a.fr:0": "", "a.fr:70000": "", "a.fr:x": "",
		"https://a.fr": "", "a.fr/x": "", "a b": "", "a.fr\nX=1": "",
	} {
		if got, ok := NormalizeEndpoint(in, 51820); got != want || ok != (want != "") {
			t.Errorf("%q : %q %t, attendu %q", in, got, ok, want)
		}
	}
}

// TestAddress : pas de doublon, 253 connecteurs, une adresse libérée resservie.
func TestAddress(t *testing.T) {
	var used []netip.Addr
	for {
		a, ok := FreeAddress(used)
		if !ok {
			break
		}
		if a == GatewayAddress {
			t.Fatal("adresse de Gatewarden donnée à un connecteur")
		}
		used = append(used, a)
	}
	if len(used) != 253 {
		t.Fatal(len(used))
	}
	freed := used[41]
	if a, ok := FreeAddress(append(append([]netip.Addr{}, used[:41]...), used[42:]...)); !ok || a != freed {
		t.Fatal(a, ok)
	}
}

// TestToken : aller et retour ; toute altération est refusée, sans la répéter.
func TestToken(t *testing.T) {
	private := NewPrivateKey()
	want := Token{Endpoint: "vpn.exemple.fr:51820", Server: NewPrivateKey().Public(), Private: private, Shared: NewSharedKey(), Address: address(7)}
	text := want.Encode()
	if got, err := ParseToken(" " + text + "\n"); err != nil || got != want {
		t.Fatal(got, err)
	}
	altered := []byte(text)
	altered[60] ^= 1
	for _, bad := range []string{"", text[:len(text)-1], text[:40], string(altered), text + "A", "autre", "gwc1_", "gwc1_é"} {
		if _, err := ParseToken(bad); !errors.Is(err, ErrTokenInvalid) || bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("%q : %v", bad, err)
		}
	}
	if _, err := ParseToken("gwc2_" + text[5:]); !errors.Is(err, ErrTokenVersion) {
		t.Error(err)
	}
	// Ni l'affichage ni le JSON ne montrent une clé.
	data, _ := json.Marshal(Connector{Name: "a", Public: want.Server, Shared: want.Shared})
	settings, _ := json.Marshal(Settings{Private: private})
	shown := fmt.Sprintf("%v %+v %#v %s %s", want, want, private, data, settings)
	for _, k := range []Key{want.Private, want.Shared, want.Server} {
		if strings.Contains(shown, k.Encode()) || strings.Contains(shown, k.Hex()) || strings.Contains(shown, fmt.Sprint([32]byte(k))) {
			t.Error("clé visible :", shown)
		}
	}
	if k, err := DecodeKey(private.Encode()); err != nil || k != private {
		t.Error(k, err)
	}
	if _, err := DecodeKey("abc"); err == nil {
		t.Error("clé trop courte acceptée")
	}
}
