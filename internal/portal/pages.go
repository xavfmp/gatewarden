package portal

import (
	"html/template"
	"log"
	"net/http"
	"strings"
)

// Les messages ci-dessous sont servis par le portail sur ses propres adresses ou
// sur celles d'un site : ils tiennent dans une page, sans script ni autre fichier.

// pageData complète un message.
type pageData struct {
	Name, Link string
}

// text est un message dans une langue. Name et Link y sont remplacés.
type text struct{ Title, Body, Action string }

// texts donne chaque message en français et en anglais.
var texts = map[string]map[string]text{
	"denied": {
		"fr": {"Accès refusé", "Vous êtes connecté en tant que %s, qui n'a pas accès à ce site.", "Changer de compte"},
		"en": {"Access denied", "You are signed in as %s, who does not have access to this site.", "Switch account"},
	},
	"badLink": {
		"fr": {"Lien non valable", "Ce lien ne mène à aucun site réservé. Repartez de l'adresse du site.", ""},
		"en": {"Invalid link", "This link does not lead to a protected site. Start again from the site's address.", ""},
	},
	"badCode": {
		"fr": {"La connexion n'a pas abouti", "Le lien a expiré, ou votre navigateur refuse les cookies de ce site. Autorisez-les, puis réessayez.", "Réessayer"},
		"en": {"Sign-in did not complete", "The link has expired, or your browser blocks cookies for this site. Allow them, then try again.", "Try again"},
	},
	"loggedOut": {
		"fr": {"Vous êtes déconnecté", "Votre session est fermée sur tous les sites.", "Se reconnecter"},
		"en": {"You are signed out", "Your session is closed on all sites.", "Sign in again"},
	},
	"logout": {
		"fr": {"Se déconnecter ?", "Vous serez déconnecté de tous les sites.", "Se déconnecter"},
		"en": {"Sign out?", "You will be signed out of all sites.", "Sign out"},
	},
}

// page est la mise en page commune.
var page = template.Must(template.New("").Parse(`<!DOCTYPE html>
<html lang="{{.Lang}}"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{{.Title}}</title>
<style>:root{color-scheme:light dark}body{font:1rem/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1.25rem}
h1{font-size:1.5rem}a,button{display:inline-block;font:inherit;padding:.6rem 1rem;border:1px solid;border-radius:.4rem;color:inherit;background:none;text-decoration:none;cursor:pointer}</style>
<h1>{{.Title}}</h1><p>{{.Body}}</p>
{{if eq .Key "logout"}}<form method="post"><button>{{.Action}}</button></form>{{else if .Action}}<p><a href="{{.Link}}">{{.Action}}</a></p>{{end}}</html>
`))

// language choisit la langue du visiteur : le français s'il est sa première
// langue, sinon l'anglais.
func language(r *http.Request) string {
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Accept-Language")), "fr") {
		return "fr"
	}
	return "en"
}

// message envoie le message key avec le code status.
func message(w http.ResponseWriter, r *http.Request, status int, key string, d pageData) {
	lang := language(r)
	t := texts[key][lang]
	if d.Link == "" {
		d.Link = "/"
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	err := page.Execute(w, map[string]string{"Lang": lang, "Key": key, "Title": t.Title,
		"Body": strings.Replace(t.Body, "%s", d.Name, 1), "Action": t.Action, "Link": d.Link})
	if err != nil {
		log.Printf("portail : page %s : %v", key, err)
	}
}
