// Package auth regroupe les mécanismes de sécurité des comptes : mots de passe,
// jetons, limitation des essais et adresses locales.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Paramètres argon2id : 64 Mio, 3 passes.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // en Kio
	argonThreads = 2
	argonKeyLen  = 32
)

// hashing borne les calculs simultanés : chacun prend 64 Mio.
var hashing = make(chan struct{}, 2)

// derive calcule la clé argon2id.
func derive(password string, salt []byte) []byte {
	hashing <- struct{}{}
	defer func() { <-hashing }()
	return argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
}

// HashPassword renvoie « sel$clé » en base64, avec un sel aléatoire.
func HashPassword(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt) // ne renvoie jamais d'erreur
	b64 := base64.RawStdEncoding.EncodeToString
	return b64(salt) + "$" + b64(derive(password, salt))
}

// VerifyPassword compare password à une empreinte de HashPassword.
func VerifyPassword(hash, password string) bool {
	saltText, keyText, ok := strings.Cut(hash, "$")
	if !ok {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(saltText)
	key, err2 := base64.RawStdEncoding.DecodeString(keyText)
	if err1 != nil || err2 != nil {
		return false
	}
	return subtle.ConstantTimeCompare(derive(password, salt), key) == 1
}

// NewToken renvoie un jeton aléatoire de 256 bits.
func NewToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken est l'empreinte d'un jeton, seule conservée en base.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Longueurs admises d'un mot de passe.
const (
	MinPassword = 12   // en caractères
	MaxPassword = 1024 // en octets : au-delà, le calcul serait un abus
)

// ValidPassword dit si password peut être choisi.
func ValidPassword(password string) bool {
	return len([]rune(password)) >= MinPassword && len(password) <= MaxPassword
}
