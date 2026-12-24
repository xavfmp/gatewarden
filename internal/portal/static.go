package portal

import (
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

// csp n'autorise que les fichiers du portail : aucun script en ligne, aucun cadre.
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// secure pose les en-têtes de sécurité communs aux réponses du portail.
func secure(h http.Header) {
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
}

// static sert la page du portail à la racine, et ses fichiers sous /assets/. Rien
// d'autre : ni liste de dossier, ni fichier de l'administration, qui n'est
// d'ailleurs pas dans ce dossier.
func static(files fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		switch {
		case name == "":
			name = "portal.html"
		case !strings.HasPrefix(name, "assets/"):
			name = ""
		}
		if files == nil || !fs.ValidPath(name) {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(files, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if t := mime.TypeByExtension(path.Ext(name)); t != "" {
			w.Header().Set("Content-Type", t)
		}
		if name != "portal.html" { // le nom contient l'empreinte du contenu
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		w.Write(data)
	}
}
