// Limite de taille du WAF : hors fichiers, un corps trop gros est refusé avant
// d'être passé au crible des règles, quelle que soit la façon de l'envoyer.
package phase0

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestWAFLimitsBodyWithoutFiles : 4 Mio de données hors fichier sont refusés (413).
func TestWAFLimitsBodyWithoutFiles(t *testing.T) {
	c := loadWAF(t)
	text := strings.Repeat("bonjour le monde ", (4<<20)/17)

	var form bytes.Buffer
	w := multipart.NewWriter(&form)
	if err := w.WriteField("champ", text); err != nil {
		t.Fatal(err)
	}
	w.Close()

	cases := []struct {
		name, contentType, body string
		chunked                 bool
	}{
		{"JSON", "application/json", `{"q":"` + text + `"}`, false},
		{"JSON sans longueur annoncée", "application/json", `{"q":"` + text + `"}`, true},
		{"formulaire", "application/x-www-form-urlencoded", "q=" + text, false},
		{"champ multipart", w.FormDataContentType(), form.String(), false},
		{"XML", "application/xml", "<a>" + text + "</a>", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body io.Reader = strings.NewReader(tc.body)
			if tc.chunked {
				// Masquer le type empêche le client d'annoncer Content-Length.
				body = struct{ io.Reader }{body}
			}
			start := time.Now()
			resp, err := c.Post("https://site.test/", tc.contentType, body)
			code := status(t, resp, err)
			if d := time.Since(start); code != http.StatusRequestEntityTooLarge || d > 500*time.Millisecond {
				t.Fatalf("statut %d en %v, attendu 413 en moins de 500 ms", code, d)
			}
		})
	}
}
