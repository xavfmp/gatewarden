package crowdsec

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// api lance un faux CrowdSec et renvoie un client qui s'y adresse.
func api(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &Client{URL: srv.URL + "/", Key: "clé", Timeout: 300 * time.Millisecond}
}

// TestStates : chaque panne a son état, dans un délai borné.
func TestStates(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	release := make(chan struct{})
	defer close(release)
	for name, tc := range map[string]struct {
		c    *Client
		want State
	}{
		"non réglé": {nil, Disabled},
		"en marche": {api(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Api-Key") != "clé" || !strings.HasPrefix(r.URL.Path, "/v1/decisions") {
				w.WriteHeader(500)
			}
			io.WriteString(w, "null")
		}), OK},
		"clé refusée": {api(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }), BadKey},
		"erreur":      {api(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }), Unreachable},
		"arrêté":      {&Client{URL: "http://" + closed.Addr().String(), Timeout: time.Second}, Unreachable},
		"lent":        {api(t, func(w http.ResponseWriter, r *http.Request) { <-release }), Unreachable},
		"redirection": {api(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "http://example.invalid/", 302) }), Unreachable},
	} {
		begin := time.Now()
		if got := tc.c.State(context.Background()); got != tc.want {
			t.Errorf("%s : %s", name, got)
		}
		if d := time.Since(begin); d > 2*time.Second {
			t.Errorf("%s : %v", name, d)
		}
	}
}

// TestBans : les bannissements décidés ici, avec leur fin ; ceux qui ne sont pas
// une adresse sont ignorés, une réponse sans fin est coupée.
func TestBans(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := api(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("origins") != "crowdsec,cscli" {
			t.Errorf("origines : %s", r.URL)
		}
		io.WriteString(w, `[{"duration":"59m59.5s","origin":"cscli","scenario":"essai","scope":"Ip","type":"ban","value":"198.51.100.7"},
			{"duration":"4h","scenario":"crowdsecurity/http-probing","scope":"Range","type":"ban","value":"198.51.100.0/24"},
			{"duration":"4h","scenario":"x","scope":"Ip","type":"ban","value":"1.2.3.4; rm -rf /"},
			{"duration":"4h","scenario":"x","scope":"Country","type":"ban","value":"FR"},
			{"duration":"4h","scenario":"x","scope":"Ip","type":"captcha","value":"198.51.100.8"}]`)
	})
	bans, err := c.Bans(context.Background(), now)
	if err != nil || len(bans) != 2 || bans[0] != (Ban{"198.51.100.7", "essai", now.Unix() + 3599}) || bans[1].Address != "198.51.100.0/24" {
		t.Fatalf("%+v %v", bans, err)
	}
	if bans, err := api(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "null") }).Bans(context.Background(), now); err != nil || bans == nil || len(bans) != 0 {
		t.Errorf("liste vide : %v %v", bans, err)
	}
	endless := api(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[")
		for i := 0; r.Context().Err() == nil; i++ {
			if _, err := fmt.Fprintf(w, `{"duration":"4h","scenario":"x","scope":"Ip","type":"ban","value":"10.0.%d.%d"},`, i/256%256, i%256); err != nil {
				return
			}
		}
	})
	if bans, err := endless.Bans(context.Background(), now); err != nil || len(bans) != maxBans {
		t.Errorf("sans fin : %d %v", len(bans), err)
	}
	if _, err := api(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"a":`) }).Bans(context.Background(), now); err == nil {
		t.Error("réponse illisible acceptée")
	}
}

// TestSharedAddress : une seule adresse privée pour tous les visiteurs trahit un
// intermédiaire ; il faut assez de requêtes pour le dire.
func TestSharedAddress(t *testing.T) {
	file := filepath.Join(t.TempDir(), "access.log")
	write := func(n int, ip func(i int) string) string {
		var b strings.Builder
		b.WriteString("ligne illisible\n")
		for i := range n {
			fmt.Fprintf(&b, `{"request":{"client_ip":%q,"uri":"/%s"}}`+"\n", ip(i), strings.Repeat("x", 100))
		}
		if err := os.WriteFile(file, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return SharedAddress(file)
	}
	gateway := func(int) string { return "172.18.0.1" }
	if got := write(2000, gateway); got != "172.18.0.1" {
		t.Errorf("passerelle : %q", got)
	}
	if got := write(49, gateway); got != "" {
		t.Errorf("trop peu : %q", got)
	}
	if got := write(100, func(int) string { return "203.0.113.5" }); got != "" {
		t.Errorf("adresse publique : %q", got)
	}
	if got := write(100, func(i int) string { return fmt.Sprintf("192.168.1.%d", i%2+1) }); got != "" {
		t.Errorf("réseau local : %q", got)
	}
	if got := SharedAddress(filepath.Join(t.TempDir(), "absent")); got != "" {
		t.Errorf("fichier absent : %q", got)
	}
}
