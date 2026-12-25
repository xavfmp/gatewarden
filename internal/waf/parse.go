package waf

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Bornes des textes gardés, en octets.
const (
	maxText   = 200
	maxPath   = 300
	maxTarget = 80
)

var (
	// fieldRE lit un champ « [nom "valeur"] » du message de Coraza, dont la valeur
	// est écrite comme une chaîne Go : ses guillemets sont échappés.
	fieldRE = regexp.MustCompile(`\[([a-z_0-9]+) ("(?:[^"\\]|\\.)*")\]`)
	// clientRE lit l'adresse du visiteur, au début du message.
	clientRE = regexp.MustCompile(`^\[client "([0-9A-Fa-f.:]+)"\]`)
	// targetRE lit le champ visé dans la donnée reconnue (« … found within
	// ARGS:q: … »). Un nom inhabituel est réduit à sa collection.
	targetRE = regexp.MustCompile(` found within ([A-Z_]+)(:[A-Za-z0-9_.\-\[\]]+)?: `)
	bareRE   = regexp.MustCompile(` found within ([A-Z_]+)`)
	hostRE   = regexp.MustCompile(`^[a-z0-9._-]{1,253}$`)
	typeRE   = regexp.MustCompile(`^[a-z0-9.+-]+/[a-z0-9.+-]+$`)
)

// fields lit les champs du message d'une règle. Le texte qui les précède peut
// contenir n'importe quoi, dont de faux champs ; ensuite, ce que le visiteur a
// envoyé est échappé. Le dernier « [file " » est donc le vrai.
func fields(msg string) map[string]string {
	start := strings.LastIndex(msg, `[file "`)
	if start < 0 {
		return nil
	}
	out := map[string]string{}
	for _, m := range fieldRE.FindAllStringSubmatch(msg[start:], -1) {
		if _, seen := out[m[1]]; seen {
			continue
		}
		if value, err := strconv.Unquote(m[2]); err == nil {
			out[m[1]] = value
		}
	}
	return out
}

// target renvoie le nom du champ visé, jamais sa valeur : ce peut être un mot de
// passe.
func target(data string) string {
	if m := targetRE.FindStringSubmatch(data); m != nil && len(m[1])+len(m[2]) <= maxTarget {
		return m[1] + m[2]
	}
	if m := bareRE.FindStringSubmatch(data); m != nil {
		return cut(m[1], maxTarget)
	}
	return ""
}

// site renvoie le nom demandé, sans son port, ou "" s'il est invraisemblable.
func site(value string) string {
	value, _, _ = strings.Cut(strings.ToLower(value), ":")
	if !hostRE.MatchString(value) {
		return ""
	}
	return value
}

// mediaType renvoie le type de contenu, sans ses paramètres, ou "" s'il est
// invraisemblable.
func mediaType(value string) string {
	value, _, _ = strings.Cut(strings.ToLower(value), ";")
	if value = strings.TrimSpace(value); len(value) > maxTarget || !typeRE.MatchString(value) {
		return ""
	}
	return value
}

// path renvoie le chemin de uri, sans ses paramètres : ni ceux qui suivent « ? », ni
// ceux qui suivent « ; », où certains sites mettent un jeton.
func path(uri string) string {
	if i := strings.IndexAny(uri, "?;"); i >= 0 {
		uri = uri[:i]
	}
	return cut(uri, maxPath)
}

// cut limite s à n octets, sans couper un caractère.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
