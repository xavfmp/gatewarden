package auth

import (
	"encoding/base32"
	"net/url"
	"strings"
	"testing"
	"time"
)

// rfcSecret est la clé des exemples publiés dans la RFC 6238, annexe B.
var rfcSecret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))

// TestCheckCode : les valeurs publiées, une période de tolérance, un seul emploi.
func TestCheckCode(t *testing.T) {
	for at, code := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if step, ok := CheckCode(rfcSecret, code, time.Unix(at, 0), 0); !ok || step != at/30 {
			t.Errorf("%d : %d %t", at, step, ok)
		}
	}
	now := time.Unix(1111111111, 0)
	step := now.Unix() / 30
	for shift, want := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		if _, ok := CheckCode(rfcSecret, "050471", now.Add(time.Duration(shift)*30*time.Second), 0); ok != want {
			t.Errorf("décalage %d : %t", shift, ok)
		}
	}
	for _, code := range []string{" 050 471 ", "050\u00a0471"} {
		if _, ok := CheckCode(rfcSecret, code, now, 0); !ok {
			t.Errorf("%q refusé", code)
		}
	}
	for _, code := range []string{"", "050472", "50471", "0050471", "٠٥٠٤٧١", "05047a"} {
		if got, ok := CheckCode(rfcSecret, code, now, 0); ok || got != 0 {
			t.Errorf("%q accepté", code)
		}
	}
	// Déjà employé : refusé, mais reconnu, pour pouvoir le dire.
	if got, ok := CheckCode(rfcSecret, "050471", now, step); ok || got != step {
		t.Errorf("code employé deux fois : %d %t", got, ok)
	}
	// Une horloge remise à l'heure après avoir été en avance n'enferme personne dehors.
	if _, ok := CheckCode(rfcSecret, "050471", now, step+5000); !ok {
		t.Error("dernier emploi dans le futur : code refusé")
	}
	if _, ok := CheckCode("pas du base32 !", "050471", now, 0); ok {
		t.Error("clé illisible acceptée")
	}
}

// TestNewSecret : 160 bits, jamais les mêmes, et une adresse que les applications lisent.
func TestNewSecret(t *testing.T) {
	a, b := NewSecret(), NewSecret()
	if len(a) != 32 || a == b {
		t.Fatal(a, b)
	}
	u, err := url.Parse(KeyURI(a, "jean+test@exemple.fr"))
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/Gatewarden:jean+test@exemple.fr" ||
		u.Query().Get("secret") != a || u.Query().Get("issuer") != "Gatewarden" {
		t.Fatal(u, err)
	}
}

// TestRecoveryCodes : dix codes distincts ; majuscules, tiret, espaces et caractères
// voisins sont indifférents.
func TestRecoveryCodes(t *testing.T) {
	shown, hashes := NewRecoveryCodes()
	seen := map[string]bool{}
	for i, code := range shown {
		if len(code) != 11 || code[5] != '-' || seen[code] {
			t.Fatal(shown)
		}
		seen[code] = true
		typed := " " + strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(code, "-", " "), "0", "o"), "1", "l"))
		if HashRecoveryCode(code) != hashes[i] || HashRecoveryCode(typed) != hashes[i] || strings.Contains(hashes[i], code[:5]) {
			t.Fatal(code, hashes[i])
		}
	}
	if len(seen) != 10 || len(hashes) != 10 {
		t.Fatal(shown)
	}
	for _, code := range []string{"", "123456", "abcde-fghjkm"} {
		if HashRecoveryCode(code) != "" {
			t.Errorf("%q pris pour un code de secours", code)
		}
	}
}
