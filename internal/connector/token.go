package connector

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
)

// Token est tout ce qu'un connecteur doit savoir pour joindre Gatewarden. C'est un
// secret : qui le possède prend la place du connecteur.
type Token struct {
	Endpoint string // adresse publique de Gatewarden, « hôte:port »
	Server   Key    // clé publique de Gatewarden
	Private  Key    // clé privée du connecteur
	Shared   Key
	Address  netip.Addr // adresse du connecteur dans le tunnel
}

// tokenPrefix annonce la première version du format.
const tokenPrefix = "gwc1_"

// Erreurs de ParseToken. Aucune ne répète le jeton.
var (
	ErrTokenVersion = errors.New("jeton d'une version inconnue : mettez le connecteur à jour")
	ErrTokenInvalid = errors.New("jeton incomplet ou mal copié")
)

// checksumSize suffit à reconnaître une erreur de copie ; les clés, elles, sont
// vérifiées par WireGuard.
const checksumSize = 4

// Encode renvoie le jeton à copier : trois clés, l'adresse IPv4, le nom de
// Gatewarden, puis un contrôle.
func (t Token) Encode() string {
	var b bytes.Buffer
	for _, k := range []Key{t.Server, t.Private, t.Shared} {
		b.Write(k[:])
	}
	address := t.Address.As4()
	b.Write(address[:])
	b.WriteString(t.Endpoint)
	sum := sha256.Sum256(b.Bytes())
	b.Write(sum[:checksumSize])
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b.Bytes())
}

// String ne montre que l'adresse de Gatewarden.
func (t Token) String() string { return "[jeton pour " + t.Endpoint + "]" }

// ParseToken lit un jeton.
func ParseToken(s string) (t Token, err error) {
	s = strings.TrimSpace(s)
	body, ok := strings.CutPrefix(s, tokenPrefix)
	if !ok {
		if strings.HasPrefix(s, "gwc") && strings.Contains(s, "_") {
			return t, ErrTokenVersion
		}
		return t, ErrTokenInvalid
	}
	data, err := base64.RawURLEncoding.DecodeString(body)
	const fixed = 3*32 + 4
	if err != nil || len(data) <= fixed+checksumSize {
		return t, ErrTokenInvalid
	}
	data, check := data[:len(data)-checksumSize], data[len(data)-checksumSize:]
	if sum := sha256.Sum256(data); !bytes.Equal(sum[:checksumSize], check) {
		return t, ErrTokenInvalid
	}
	t.Server, t.Private, t.Shared = Key(data[:32]), Key(data[32:64]), Key(data[64:96])
	t.Address = netip.AddrFrom4([4]byte(data[96:fixed]))
	t.Endpoint = string(data[fixed:])
	return t, nil
}
