package caddycfg

import (
	"bufio"
	"database/sql"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/host"
	"gatewarden/internal/portal"
	"gatewarden/internal/store"
)

// membersOnly réserve un hôte aux membres.
func membersOnly(p *host.Host) {
	p.Protection = host.DefaultProtection()
	p.Access, p.ForceHTTPS = host.AccessMembers, true
}

// asPortal fait d'un hôte le portail.
func asPortal(p *host.Host) { p.Kind, p.ForceHTTPS = host.KindPortal, true }

// withPortal renvoie les options avec un portail.
func withPortal() Options {
	o := opts
	o.PortalSocket = "/run/gatewarden/portal.sock"
	return o
}

// TestAccessAbsentWhenPublic : un site public ne garde du portail que le retrait de son
// cookie, et rien s'il n'y a pas de portail.
func TestAccessAbsentWhenPublic(t *testing.T) {
	hosts := []host.Host{h(1, "a.fr", func(p *host.Host) { p.Protection = host.DefaultProtection() })}
	with, err := Build(hosts, nil, withPortal())
	if err != nil {
		t.Fatal(err)
	}
	lacks(t, string(with), "atewarden-", "Remote", "/portal")
	without, err := Build(hosts, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	lacks(t, string(without), "atewarden-", "Remote", "portal", "__Host")
}

// TestAccessOrder : adresse bannie, connexion, pare-feu, puis cible.
func TestAccessOrder(t *testing.T) {
	o := withPortal()
	o.CrowdSec = withCrowdSec().CrowdSec
	s := built(t, o, []host.Host{h(1, "a.fr", protected(host.WAFBlock), membersOnly, banned)}, https...)
	last := -1
	for _, part := range []string{`"handler":"crowdsec"`, `"Remote-User"`, `/run/gatewarden/portal.sock`, `"handler":"waf"`, `"dial":"app:8080"`} {
		i := strings.LastIndex(s, part)
		if i <= last {
			t.Fatalf("%s à %d, après %d : %s", part, i, last, s)
		}
		last = i
	}
	lacks(t, built(t, o, []host.Host{h(1, "a.fr", membersOnly)}, append(plain, "routes")...), "app:8080")
}

// TestAccessStreamTimeout : une connexion WebSocket d'un site réservé a une fin,
// même si rien d'autre ne change, pour qu'un accès retiré le soit vraiment.
func TestAccessStreamTimeout(t *testing.T) {
	has(t, built(t, withPortal(), []host.Host{h(1, "a.fr", membersOnly)}, https...), `"stream_timeout":"24h"`)
	lacks(t, built(t, withPortal(), []host.Host{h(1, "a.fr")}, https...), "stream_timeout")
}

// TestAccessNeedsPortal : sans socket, un site réservé n'est pas servi en clair.
func TestAccessNeedsPortal(t *testing.T) {
	for _, change := range []func(*host.Host){membersOnly, asPortal} {
		if _, err := Build([]host.Host{h(1, "a.fr", change)}, nil, opts); err == nil {
			t.Error("accepté")
		}
	}
}

// TestPortalRoute : le portail ne relaie qu'à la socket, et CrowdSec peut le
// protéger.
func TestPortalRoute(t *testing.T) {
	o := withPortal()
	o.CrowdSec = withCrowdSec().CrowdSec
	s := built(t, o, []host.Host{h(4, "auth.a.fr", asPortal, banned)}, append(https, "routes")...)
	has(t, s, `"handler":"crowdsec"`, `"dial":"unix//run/gatewarden/portal.sock"`, `"X-Gatewarden-Role":["portal"]`)
	lacks(t, s, "app:8080")
}

// accessBench est un vrai Caddy devant un vrai portail : auth.a.fr, a.fr et b.fr,
// réservés, et nu.fr, public.
type accessBench struct {
	t      *testing.T
	site   site
	db     *store.Store
	portal *portal.Portal
	member store.Member
	hits   atomic.Int32
	logs   *lockedBuffer
}

// newAccessBench lance le banc ; chaque site est modifié par change.
func newAccessBench(t *testing.T, target http.HandlerFunc, change ...func(*host.Host)) *accessBench {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	b := &accessBench{t: t, db: db, logs: &lockedBuffer{}, member: store.Member{Name: "alice", Groups: []string{"famille"}, Enabled: true}}
	b.member.Normalize()
	secure := []func(*host.Host){membersOnly, func(p *host.Host) { p.AccessPaths = []string{"/api/"} }}
	hosts := []host.Host{h(1, "auth.a.fr", asPortal), h(2, "a.fr", append(secure, change...)...), h(3, "b.fr", append(secure, change...)...), h(4, "nu.fr")}
	err = db.Tx(t.Context(), func(tx *sql.Tx) error {
		if err := store.CreateMember(tx, &b.member); err != nil {
			return err
		}
		if err := store.SetMemberPassword(tx, b.member.ID, auth.HashPassword("mot de passe d'alice")); err != nil {
			return err
		}
		for i := range hosts {
			if err := store.CreateHost(tx, &hosts[i]); err != nil {
				return err
			}
			hosts[i].ForceHTTPS = false // le banc n'a pas de TLS
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	b.portal = portal.New(db, portal.Config{})
	socket := filepath.Join(dir, "portal.sock")
	go b.portal.Serve(socket)
	t.Cleanup(func() { b.portal.Close() })
	for range 100 {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	b.site = serveWith(t, withRequestLog(Options{PortalSocket: socket}), b.logs, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.hits.Add(1)
		target(w, r)
	}), hosts...)
	return b
}

// visitor est un navigateur : il garde les cookies de chaque nom.
type visitor struct {
	b   *accessBench
	jar map[string]map[string]string
}

// request prépare une requête vers name, cookies compris.
func (v *visitor) request(method, name, uri string, body io.Reader, headers ...string) *http.Request {
	req, err := http.NewRequest(method, "http://"+v.b.site.addr, body)
	if err != nil {
		v.b.t.Fatal(err)
	}
	// L'adresse part telle quelle, même si elle est inhabituelle.
	path, query, _ := strings.Cut(uri, "?")
	req.URL.Opaque, req.URL.RawQuery, req.Host = path, query, name
	if strings.HasPrefix(path, "//") {
		req.URL.Opaque = "http://" + name + path // forme absolue : seule façon de garder //
	}
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	for k, value := range v.jar[name] {
		req.AddCookie(&http.Cookie{Name: k, Value: value})
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header[headers[i]] = []string{headers[i+1]} // sans mise en forme du nom
	}
	return req
}

// do envoie la requête sans suivre de redirection, et garde les cookies.
func (v *visitor) do(req *http.Request) (*http.Response, string) {
	v.b.t.Helper()
	c := http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		v.b.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	for _, c := range resp.Cookies() {
		if v.jar[req.Host] == nil {
			v.jar[req.Host] = map[string]string{}
		}
		v.jar[req.Host][c.Name] = c.Value
	}
	return resp, string(data)
}

// get demande une page et suit les redirections vers https.
func (v *visitor) get(name, uri string) (*http.Response, string) {
	v.b.t.Helper()
	for range 8 {
		resp, body := v.do(v.request("GET", name, uri, nil))
		l := resp.Header.Get("Location")
		if l == "" {
			return resp, body
		}
		u, err := url.Parse(l)
		if err != nil {
			v.b.t.Fatal(err)
		}
		name, uri = u.Host, u.RequestURI()
	}
	v.b.t.Fatal("boucle de redirections")
	return nil, ""
}

// signIn connecte alice sur le portail.
func (b *accessBench) signIn() *visitor {
	b.t.Helper()
	v := &visitor{b, map[string]map[string]string{}}
	resp, body := v.do(v.request("POST", "auth.a.fr", "/api/login", strings.NewReader(`{"name":"alice","password":"mot de passe d'alice"}`), "Origin", "https://auth.a.fr"))
	if resp.StatusCode != http.StatusOK {
		b.t.Fatal(resp.StatusCode, body)
	}
	return v
}

// TestAccess : le vrai Caddy et le vrai portail, du visiteur à la cible.
func TestAccess(t *testing.T) {
	b := newAccessBench(t, func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		var identity []string
		for k, v := range r.Header {
			if strings.HasPrefix(strings.ReplaceAll(strings.ToLower(k), "_", "-"), "remote-") {
				identity = append(identity, k+"="+v[0])
			}
		}
		slices.Sort(identity)
		fmt.Fprintf(w, "%s %s %d %v cookie=%s", r.Method, r.RequestURI, n, identity, r.Header.Get("Cookie"))
	})
	anonymous := &visitor{b, map[string]map[string]string{}}
	pretend := []string{"Remote-User", "alice", "Remote_User", "alice", "remote-groups", "famille", "X-Forwarded-Uri", "/api/", "X-Forwarded-Method", "GET",
		"X-Gatewarden-Role", "portal", "X-Gatewarden-Host", "4", "X-Forwarded-Host", "nu.fr"}
	for _, uri := range []string{"/", "/x?y", "/api/../admin", "/api/%2e%2e/admin", "/api/..%2fadmin", "/API/", "//api/", "/verify", "/.gatewarden", "/api/..;/admin"} {
		if resp, body := anonymous.do(anonymous.request("GET", "a.fr", uri, nil, pretend...)); resp.StatusCode != http.StatusFound {
			t.Errorf("%s : %d %s", uri, resp.StatusCode, body)
		}
	}
	// Les adresses du portail ne mènent jamais à la cible.
	for _, uri := range []string{"/.gatewarden/x", "/.GATEWARDEN/auth", "/.gatewarden/../secret"} {
		anonymous.do(anonymous.request("GET", "a.fr", uri, nil, pretend...))
	}
	if n := b.hits.Load(); n != 0 {
		t.Fatalf("%d requêtes anonymes ont atteint la cible", n)
	}
	// Un chemin exempté atteint la cible, sans identité empruntée.
	resp, body := anonymous.do(anonymous.request("POST", "a.fr", "/api/v1?a=b", strings.NewReader("abc"), pretend...))
	if resp.StatusCode != 200 || body != "POST /api/v1?a=b 3 [] cookie=" {
		t.Fatal(resp.StatusCode, body)
	}

	alice := b.signIn()
	for _, name := range []string{"a.fr", "b.fr"} { // une seule connexion pour les deux
		resp, body := alice.get(name, "/p%2fq?r=s")
		if resp.StatusCode != 200 || !strings.HasPrefix(body, "GET /p%2fq?r=s 0 [Remote-Groups=famille Remote-Name=alice Remote-User=alice]") {
			t.Fatal(name, resp.StatusCode, body)
		}
	}
	// Envoi de 20 Mio ; les cookies du portail ne vont pas à la cible, les autres si.
	alice.jar["a.fr"]["app"] = "1"
	resp, body = alice.do(alice.request("POST", "a.fr", "/", io.LimitReader(zeros{}, 20<<20), append(pretend, "Remote-User", "root")...))
	if resp.StatusCode != 200 || !strings.HasPrefix(body, "POST / 20971520 [Remote-Groups=famille Remote-Name=alice Remote-User=alice]") || !strings.HasSuffix(body, "cookie=app=1") {
		t.Fatal(resp.StatusCode, body)
	}
	// Se présenter avec des en-têtes n'aide pas non plus sur le portail.
	if resp, body := anonymous.do(anonymous.request("GET", "auth.a.fr", "/api/me", nil, "X-Gatewarden-Role", "verify", "X-Gatewarden-Host", "4")); resp.StatusCode != http.StatusUnauthorized {
		t.Fatal(resp.StatusCode, body)
	}
}

// zeros est une source sans fin.
type zeros struct{}

// Read remplit p. Sans effacer, p garderait des restes d'en-têtes, qui passeraient pour des
// séparateurs de formulaire.
func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// TestAccessWebSocket : ouvert avec une session, refusé sans.
func TestAccessWebSocket(t *testing.T) {
	b := newAccessBench(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			return
		}
		c, rw, _ := w.(http.Hijacker).Hijack()
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		line, _ := rw.ReadString('\n')
		io.WriteString(c, "echo "+line)
	})
	open := func(v *visitor) string {
		c, err := net.Dial("tcp", b.site.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		req := v.request("GET", "a.fr", "/ws", nil, "Connection", "Upgrade", "Upgrade", "websocket", "Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-Fetch-Mode", "websocket")
		c.SetDeadline(time.Now().Add(5 * time.Second))
		req.Write(c)
		r := bufio.NewReader(c)
		resp, err := http.ReadResponse(r, req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			return resp.Status
		}
		io.WriteString(c, "salut\n")
		line, _ := r.ReadString('\n')
		return line
	}
	if got := open(&visitor{b, map[string]map[string]string{}}); got != "401 Unauthorized" || b.hits.Load() != 0 {
		t.Fatal(got)
	}
	v := b.signIn()
	v.get("a.fr", "/")
	if got := open(v); got != "echo salut\n" {
		t.Fatal(got)
	}
}

// TestAccessBeforeWAF : une attaque anonyme n'est même pas analysée ; celle d'un
// membre est refusée.
func TestAccessBeforeWAF(t *testing.T) {
	b := newAccessBench(t, func(http.ResponseWriter, *http.Request) {}, func(p *host.Host) {
		p.Security = host.DefaultSecurity()
		p.WAF = host.WAFBlock
	})
	anonymous := &visitor{b, map[string]map[string]string{}}
	if resp, _ := anonymous.do(anonymous.request("GET", "a.fr", attack, nil)); resp.StatusCode != http.StatusFound {
		t.Fatal(resp.StatusCode)
	}
	v := b.signIn()
	if resp, body := v.get("a.fr", "/"); resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode, body)
	}
	if resp, _ := v.do(v.request("GET", "a.fr", attack, nil)); resp.StatusCode != http.StatusForbidden {
		t.Fatal(resp.StatusCode)
	}
}

// TestPortalDown : portail arrêté, plus personne n'entre, pas même un membre déjà
// connecté ; les sites publics ne sont pas gênés.
func TestPortalDown(t *testing.T) {
	b := newAccessBench(t, func(http.ResponseWriter, *http.Request) {})
	v := b.signIn()
	if resp, body := v.get("a.fr", "/"); resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode, body)
	}
	b.portal.Close()
	before := b.hits.Load()
	for _, uri := range []string{"/", "/api/"} {
		if resp, _ := v.do(v.request("GET", "a.fr", uri, nil)); resp.StatusCode != http.StatusBadGateway {
			t.Errorf("%s : %d", uri, resp.StatusCode)
		}
	}
	if b.hits.Load() != before {
		t.Fatal("la cible a été appelée")
	}
	if resp, _ := v.do(v.request("GET", "nu.fr", "/", nil)); resp.StatusCode != 200 {
		t.Error("site public :", resp.StatusCode)
	}
	b.site.stop() // le journal n'est complet qu'une fois Caddy arrêté
	if !strings.Contains(b.logs.String(), "portal.sock") {
		t.Error("rien dans le journal")
	}
}

// TestAccessThroughput mesure le coût du contrôle d'accès, avec BENCH=1 seulement.
func TestAccessThroughput(t *testing.T) {
	if os.Getenv("BENCH") == "" {
		t.Skip("mesure : BENCH=1")
	}
	b := newAccessBench(t, func(http.ResponseWriter, *http.Request) {})
	v := b.signIn()
	v.get("a.fr", "/")
	for _, name := range []string{"nu.fr", "a.fr", "nu.fr", "a.fr"} {
		hammer(t, name, func() *http.Request { return v.request("GET", name, "/", nil) })
	}
}

// hammer envoie des requêtes pendant 5 secondes, sur 32 connexions, et journalise
// le débit sous le nom label. Il renvoie le nombre de requêtes.
func hammer(t *testing.T, label string, request func() *http.Request) int {
	var mu sync.Mutex
	var all []time.Duration
	var wg sync.WaitGroup
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
	end := time.Now().Add(5 * time.Second)
	for range 32 {
		wg.Go(func() {
			var mine []time.Duration
			for time.Now().Before(end) {
				start := time.Now()
				resp, err := client.Do(request())
				if err != nil || resp.StatusCode != 200 {
					t.Error(resp, err)
					return
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				mine = append(mine, time.Since(start))
			}
			mu.Lock()
			all = append(all, mine...)
			mu.Unlock()
		})
	}
	wg.Wait()
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	t.Logf("%s : %d req/s, p50 %v, p99 %v", label, len(all)/5, all[len(all)/2], all[len(all)*99/100])
	return len(all)
}
