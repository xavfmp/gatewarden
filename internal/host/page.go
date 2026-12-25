package host

import (
	"strings"
	"unicode/utf8"
)

// Limites de la page d'un domaine en 404. Elle est copiée dans la configuration de Caddy.
const (
	MaxPageTitle   = 120      // caractères
	MaxPageMessage = 2000     // caractères
	MaxPageHTML    = 64 << 10 // octets
)

// Page est ce que montre un domaine en 404. Title et Message remplacent les textes de la
// page de base, chacun s'il n'est pas vide ; HTML, s'il ne l'est pas, la remplace en entier.
type Page struct {
	Title   string `json:"pageTitle"`
	Message string `json:"pageMessage"`
	HTML    string `json:"pageHtml"`
}

// normalize retire les espaces autour des textes. Un HTML sans rien d'écrit vaut vide.
func (p *Page) normalize() {
	p.Title, p.Message = strings.TrimSpace(p.Title), strings.TrimSpace(p.Message)
	if strings.TrimSpace(p.HTML) == "" {
		p.HTML = ""
	}
}

// validate signale les textes trop longs.
func (p Page) validate(add func(field, code string)) {
	if utf8.RuneCountInString(p.Title) > MaxPageTitle {
		add("pageTitle", "page_too_long")
	}
	if utf8.RuneCountInString(p.Message) > MaxPageMessage {
		add("pageMessage", "page_too_long")
	}
	if len(p.HTML) > MaxPageHTML {
		add("pageHtml", "page_too_long")
	}
}
