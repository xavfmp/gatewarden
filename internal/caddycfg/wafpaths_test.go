package caddycfg

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/host"
)

// TestWAFPaths : un chemin exempté échappe au pare-feu, et lui seul. Une adresse que la cible
// pourrait lire autrement reste analysée.
func TestWAFPaths(t *testing.T) {
	s := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }),
		h(1, "a.fr", protected(host.WAFBlock, func(s *host.Security) { s.WAFPaths = []string{"/seafhttp/", "/a.b/c/"} })),
		h(2, "autre.fr", protected(host.WAFBlock)))
	// raw envoie l'adresse telle quelle, avec un en-tête que CRS interdit (envoi en morceaux).
	raw := func(domain, uri string) int {
		t.Helper()
		c, err := net.Dial("tcp", s.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		body := strings.Repeat("x", 100)
		fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nContent-Type: text/plain\r\nContent-Range: bytes 0-99/500\r\nContent-Length: %d\r\n\r\n%s", uri, domain, len(body), body)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(uri, err)
		}
		return resp.StatusCode
	}
	for uri, want := range map[string]int{
		"/seafhttp/upload-aj/x?ret-json=1": 200, "/seafhttp": 200, "/seafhttp?a=../b": 200, "/seafhttp/un%20nom": 200, "/a.b/c/": 200,
		"/": 403, "/autre/seafhttp/": 403, "/seafhttpx/": 403, "/SEAFHTTP/x": 403, "/axb/c/": 403, "/?/seafhttp/": 403,
		"/seafhttp/../admin": 403, "/seafhttp/%2e%2e/admin": 403, "/seafhttp/..%2Fadmin": 403, "/seafhttp/..;/admin": 403,
		`/seafhttp/..\admin`: 403, "/seafhttp//admin": 403, "/seafhttp/%252e%252e/admin": 403, "/seafhttp/.": 403,
	} {
		if got := raw("a.fr", uri); got != want && !(want == 403 && got == 400) {
			t.Errorf("%s : %d au lieu de %d", uri, got, want)
		}
	}
	if got := raw("autre.fr", "/seafhttp/"); got != 403 {
		t.Error("autre site :", got)
	}
}
