package connector

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

// Key est une clé de WireGuard : privée, publique ou partagée.
type Key [32]byte

// NewPrivateKey crée une clé privée.
func NewPrivateKey() Key {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil { // rand.Reader n'échoue pas
		panic(err)
	}
	return Key(k.Bytes())
}

// NewSharedKey crée une clé partagée. Ajoutée à l'échange de WireGuard, elle
// protège ce qui serait enregistré aujourd'hui et attaqué plus tard par un
// ordinateur quantique.
func NewSharedKey() (k Key) {
	rand.Read(k[:]) // n'échoue pas
	return k
}

// Public renvoie la clé publique de la clé privée k.
func (k Key) Public() Key {
	private, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil { // toute suite de 32 octets convient
		panic(err)
	}
	return Key(private.PublicKey().Bytes())
}

// String ne montre pas la clé : elle ne doit pas finir dans un journal.
func (Key) String() string { return "[clé masquée]" }

// GoString fait de même pour %#v.
func (Key) GoString() string { return "[clé masquée]" }

// Encode renvoie la clé telle qu'enregistrée, comme l'écrit l'outil wg.
func (k Key) Encode() string { return base64.StdEncoding.EncodeToString(k[:]) }

// Hex renvoie la clé telle que l'attend wireguard-go.
func (k Key) Hex() string { return hex.EncodeToString(k[:]) }

// DecodeKey lit une clé écrite par Encode.
func DecodeKey(s string) (k Key, err error) {
	data, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(data) != len(k) {
		return k, errors.New("clé illisible")
	}
	return Key(data), nil
}
