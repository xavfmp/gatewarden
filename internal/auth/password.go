// Package auth regroupe les mécanismes de sécurité des comptes : mots de passe,
// jetons, limitation des essais et adresses locales.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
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

// Pool borne les calculs d'empreinte simultanés, qui prennent chacun 64 Mio, et
// ceux qui attendent leur tour.
type Pool struct{ running, waiting chan struct{} }

// ErrBusy : trop de calculs attendent déjà.
var ErrBusy = errors.New("trop de connexions simultanées")

// NewPool crée un Pool de running calculs simultanés et waiting en attente.
func NewPool(running, waiting int) *Pool {
	return &Pool{make(chan struct{}, running), make(chan struct{}, running+waiting)}
}

// do exécute fn à son tour, ou renvoie ErrBusy.
func (p *Pool) do(fn func()) error {
	select {
	case p.waiting <- struct{}{}:
	default:
		return ErrBusy
	}
	defer func() { <-p.waiting }()
	p.running <- struct{}{}
	defer func() { <-p.running }()
	fn()
	return nil
}

// Verify est VerifyPassword dans ce Pool.
func (p *Pool) Verify(hash, password string) (ok bool, err error) {
	err = p.do(func() { ok = verify(hash, password) })
	return ok, err
}

// Hash est HashPassword dans ce Pool.
func (p *Pool) Hash(password string) (hash string, err error) {
	err = p.do(func() { hash = newHash(password) })
	return hash, err
}

// Fill occupe toutes les places et renvoie de quoi les libérer. Pour les tests.
func (p *Pool) Fill() (release func()) {
	for range cap(p.waiting) {
		p.waiting <- struct{}{}
	}
	return func() {
		for range cap(p.waiting) {
			<-p.waiting
		}
	}
}

// admin sert l'administration : tous attendent leur tour, sans refus.
var admin = make(chan struct{}, 2)

// derive calcule la clé argon2id.
func derive(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
}

// HashPassword renvoie « sel$clé » en base64, avec un sel aléatoire.
func HashPassword(password string) string {
	admin <- struct{}{}
	defer func() { <-admin }()
	return newHash(password)
}

// newHash est HashPassword sans limite de calculs simultanés.
func newHash(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt) // ne renvoie jamais d'erreur
	b64 := base64.RawStdEncoding.EncodeToString
	return b64(salt) + "$" + b64(derive(password, salt))
}

// VerifyPassword compare password à une empreinte de HashPassword.
func VerifyPassword(hash, password string) bool {
	admin <- struct{}{}
	defer func() { <-admin }()
	return verify(hash, password)
}

// verify est VerifyPassword sans limite de calculs simultanés.
func verify(hash, password string) bool {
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
