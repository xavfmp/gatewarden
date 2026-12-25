package caddycfg

import (
	"cmp"
	_ "embed"
	"strings"
	"text/template"

	"gatewarden/internal/host"
)

//go:embed notfound.html
var notFoundSource string

// notFoundTemplate est la page de base des domaines en 404. Elle échappe elle-même les
// textes saisis ; html/template retirerait du modèle ses commentaires.
var notFoundTemplate = template.Must(template.New("notfound").Parse(notFoundSource))

// NotFoundPage renvoie la page que montre un domaine en 404. La version anglaise
// n'accompagne que les textes d'origine : elle contredirait des textes personnels.
func NotFoundPage(p host.Page) string {
	if p.HTML != "" {
		return p.HTML
	}
	var out strings.Builder
	// Écrire dans un strings.Builder n'échoue pas, et les données ont toujours cette forme.
	_ = notFoundTemplate.Execute(&out, struct {
		Title, Message string
		English        bool
	}{
		cmp.Or(p.Title, "Page introuvable"),
		cmp.Or(p.Message, "Il n’y a rien à cette adresse. Vérifiez-la, ou contactez la personne qui vous l’a donnée."),
		p.Title == "" && p.Message == "",
	})
	return out.String()
}

// literal protège un texte des remplacements de Caddy : sans cela, une page contenant
// {env.X} ou {file.X} publierait une variable ou un fichier du conteneur.
var literal = strings.NewReplacer("{", `\{`, "}", `\}`)

// notFoundHandler répond 404 : la page à un navigateur, rien aux applications ni aux
// images d'une page.
func notFoundHandler(p host.Page) object {
	headers := object{"Content-Type": []string{"text/html; charset=utf-8"}, "Cache-Control": []string{"no-store"},
		"Vary": []string{"Accept"}, "X-Content-Type-Options": []string{"nosniff"}}
	if p.HTML == "" { // une page à soi peut charger ce qu'elle veut
		headers["Content-Security-Policy"] = []string{"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'"}
	}
	return object{"handler": "subroute", "routes": []any{
		object{"terminal": true, "match": []any{object{"header": object{"Accept": []string{"*text/html*"}}}}, "handle": []any{object{
			"handler": "static_response", "status_code": 404, "headers": headers, "body": literal.Replace(NotFoundPage(p))}}},
		object{"handle": []any{object{"handler": "static_response", "status_code": 404, "headers": object{"Vary": []string{"Accept"}}}}},
	}}
}
