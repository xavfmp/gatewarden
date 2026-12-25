package caddycfg

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"gatewarden/internal/host"
)

// TestNotFoundPage : les textes saisis remplacent ceux de base, échappés ; le HTML
// remplace tout.
func TestNotFoundPage(t *testing.T) {
	base := NotFoundPage(host.Page{})
	if !strings.Contains(base, "<h1>Page introuvable</h1>") || !strings.Contains(base, "Page not found") || !strings.Contains(base, "/* Couleurs claires") {
		t.Error(base)
	}
	own := NotFoundPage(host.Page{Title: "Fermé <b>", Message: "Retour en mai"})
	if !strings.Contains(own, "<h1>Fermé &lt;b&gt;</h1>") || !strings.Contains(own, "<p>Retour en mai</p>") || strings.Contains(own, "Page not found") {
		t.Error(own)
	}
	if got := NotFoundPage(host.Page{Title: "x", HTML: "<p>à moi"}); got != "<p>à moi" {
		t.Error(got)
	}
}

// TestNotFoundServed : Caddy sert la page telle quelle, sans remplacer ce qui ressemble à
// ses variables, et seulement à un navigateur.
func TestNotFoundServed(t *testing.T) {
	t.Setenv("GATEWARDEN_ESSAI", "fuite")
	own := `<style>p{color:red}</style><p>{env.GATEWARDEN_ESSAI} {http.request.host} \{x\} \\ {}</p>`
	closed := func(p host.Page) func(*host.Host) {
		return func(h *host.Host) { h.Kind, h.Page = host.KindNotFound, p }
	}
	s := serveWith(t, Options{}, nil, http.NotFoundHandler(), h(1, "a.fr", closed(host.Page{})), h(2, "b.fr", closed(host.Page{HTML: own})))
	for _, c := range []struct{ domain, accept, body string }{
		{"a.fr", "text/html,*/*;q=0.8", NotFoundPage(host.Page{})},
		{"b.fr", "text/html,*/*;q=0.8", own},
		{"a.fr", "application/json", ""},
		{"b.fr", "image/avif,*/*", ""},
	} {
		req, _ := http.NewRequest("GET", "http://"+s.addr+"/x", nil)
		req.Host = c.domain
		req.Header.Set("Accept", c.accept)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 404 || string(data) != c.body || resp.Header.Get("Vary") != "Accept" {
			t.Errorf("%s, %s : %d %v\n%s", c.domain, c.accept, resp.StatusCode, resp.Header, data)
		}
		if strict := resp.Header.Get("Content-Security-Policy") != ""; strict != (c.domain == "a.fr" && c.body != "") {
			t.Errorf("%s : %v", c.domain, resp.Header)
		}
	}
}
