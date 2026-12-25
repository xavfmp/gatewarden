package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
)

// Codes à six chiffres (TOTP, RFC 6238), avec les réglages que toutes les applications
// comprennent : SHA-1, trente secondes. SHA-1 n'a pas ici la faiblesse qui l'a fait
// abandonner ailleurs : il sert dans un HMAC.
const (
	codePeriod = 30 // secondes
	codeDigits = 6
)

// keyEncoding est l'écriture des clés dans les applications.
var keyEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret tire une clé de 160 bits, en base32.
func NewSecret() string {
	key := make([]byte, 20)
	rand.Read(key) // ne renvoie jamais d'erreur
	return keyEncoding.EncodeToString(key)
}

// KeyURI est l'adresse que porte le QR code.
func KeyURI(secret, email string) string {
	return (&url.URL{Scheme: "otpauth", Host: "totp", Path: "/Gatewarden:" + email,
		RawQuery: url.Values{"secret": {secret}, "issuer": {"Gatewarden"}}.Encode()}).String()
}

// CheckCode dit si code est celui de la clé secret à now, à une période près, et n'a pas
// déjà servi : last est la période du dernier code accepté. step est celle de ce code ;
// il est donné aussi pour un code déjà employé, et vaut 0 pour un code faux.
func CheckCode(secret, code string, now time.Time, last int64) (step int64, ok bool) {
	key, err := keyEncoding.DecodeString(secret)
	if err != nil {
		return 0, false
	}
	code = withoutSpaces(code)
	current := now.Unix() / codePeriod
	if last > current+1 {
		last = 0 // l'horloge avançait alors : sans cela, aucun code ne passerait avant longtemps
	}
	for s := current - 1; s <= current+1; s++ {
		if subtle.ConstantTimeCompare([]byte(codeAt(key, s)), []byte(code)) == 1 {
			step = s // toutes les périodes sont essayées : la durée n'apprend rien
		}
	}
	return step, step > last
}

// codeAt calcule le code de la période step (RFC 4226, section 5.3).
func codeAt(key []byte, step int64) string {
	mac := hmac.New(sha1.New, key)
	binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	at := sum[len(sum)-1] & 0xf
	n := binary.BigEndian.Uint32(sum[at:]) & 0x7fffffff
	return fmt.Sprintf("%0*d", codeDigits, n%1_000_000)
}

// CodeAt renvoie le code de la clé secret à now, ce que ferait un téléphone. Pour les tests.
func CodeAt(secret string, now time.Time) string {
	key, _ := keyEncoding.DecodeString(secret)
	return codeAt(key, now.Unix()/codePeriod)
}

// withoutSpaces retire les espaces, que les applications affichent au milieu des codes.
func withoutSpaces(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}
