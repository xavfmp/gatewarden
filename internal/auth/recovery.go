package auth

import (
	"crypto/rand"
	"strings"
)

// recoveryAlphabet évite les lettres qu'on confond avec un chiffre : i, l et o. Son
// trente-deuxième caractère fait valoir cinq bits à chacun.
const recoveryAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"

// Codes de secours : dix, de 50 bits, à usage unique.
const (
	recoveryCount = 10
	recoveryChars = 10
)

// NewRecoveryCodes tire dix codes : tels qu'à noter (« xxxxx-xxxxx »), et leurs
// empreintes, seules enregistrées.
func NewRecoveryCodes() (shown, hashes []string) {
	for range recoveryCount {
		random := make([]byte, recoveryChars)
		rand.Read(random) // ne renvoie jamais d'erreur
		for i, b := range random {
			random[i] = recoveryAlphabet[b%32]
		}
		code := string(random[:5]) + "-" + string(random[5:])
		shown = append(shown, code)
		hashes = append(hashes, HashRecoveryCode(code))
	}
	return shown, hashes
}

// HashRecoveryCode renvoie l'empreinte d'un code saisi, ou "" s'il n'en a pas la forme.
// Majuscules, espaces, tiret et lettres voisines d'un chiffre sont indifférents.
func HashRecoveryCode(code string) string {
	code = strings.NewReplacer("-", "", "o", "0", "i", "1", "l", "1").Replace(strings.ToLower(withoutSpaces(code)))
	if len(code) != recoveryChars || strings.Trim(code, recoveryAlphabet) != "" {
		return ""
	}
	return HashToken(code)
}
