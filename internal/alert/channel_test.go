package alert

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gatewarden/internal/store"
)

// certificate est un certificat pour example.com et 127.0.0.1, et l'autorité à croire.
func certificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	s := httptest.NewTLSServer(nil)
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return s.TLS.Certificates[0], roots
}

// mailServer est un faux serveur SMTP.
type mailServer struct {
	security string   // tls, starttls ou none
	auth     string   // méthodes annoncées ; vide : aucune
	refuse   []string // destinataires refusés
	greeting string   // remplace l'accueil
	cert     tls.Certificate

	mu    sync.Mutex
	users []string // « nom/mot de passe »
	to    []string
	data  string
	clear bool // une authentification a été tentée en clair
}

// start écoute et renvoie le port.
func (s *mailServer) start(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func (s *mailServer) serve(c net.Conn) {
	defer func() { c.Close() }()
	config := &tls.Config{Certificates: []tls.Certificate{s.cert}}
	secure := s.security == "tls"
	if secure {
		c = tls.Server(c, config)
	}
	r := bufio.NewReader(c)
	say := func(line string) { io.WriteString(c, line+"\r\n") }
	read := func() string { line, _ := r.ReadString('\n'); return strings.TrimRight(line, "\r\n") }
	decode := func(v string) string { b, _ := base64.StdEncoding.DecodeString(v); return string(b) }
	login := func(user, password string) {
		s.mu.Lock()
		s.users, s.clear = append(s.users, user+"/"+password), s.clear || !secure
		s.mu.Unlock()
		if password == "bon" {
			say("235 ok")
		} else {
			say("535 non")
		}
	}
	if s.greeting != "" {
		say(s.greeting)
		return
	}
	say("220 test")
	for {
		line := read()
		verb, rest, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "":
			return
		case "EHLO":
			say("250-test")
			if s.security == "starttls" && !secure {
				say("250-STARTTLS")
			}
			if s.auth != "" {
				say("250-AUTH " + s.auth)
			}
			say("250 8BITMIME")
		case "STARTTLS":
			say("220 go")
			c, secure = tls.Server(c, config), true
			r = bufio.NewReader(c)
		case "AUTH":
			method, initial, _ := strings.Cut(rest, " ")
			if method == "PLAIN" {
				parts := strings.Split(decode(initial), "\x00")
				login(parts[1], parts[2])
				continue
			}
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
			user := decode(read())
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
			login(user, decode(read()))
		case "RCPT":
			if slices.ContainsFunc(s.refuse, func(a string) bool { return strings.Contains(rest, a) }) {
				say("550 inconnu")
				continue
			}
			s.mu.Lock()
			s.to = append(s.to, rest)
			s.mu.Unlock()
			say("250 ok")
		case "DATA":
			say("354 go")
			var text strings.Builder
			for line := read(); line != "."; line = read() {
				text.WriteString(strings.TrimPrefix(line, ".") + "\r\n")
			}
			s.mu.Lock()
			s.data = text.String()
			s.mu.Unlock()
			say("250 ok")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

// codeOf renvoie le code d'un échec d'envoi, "" sans erreur.
func codeOf(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		return ""
	}
	var e *SendError
	if !errors.As(err, &e) {
		t.Fatalf("%T %v", err, err)
	}
	return strings.TrimPrefix(e.Code, "alert_")
}

// TestSMTP : un vrai dialogue, chiffré des deux façons, avec les deux authentifications.
func TestSMTP(t *testing.T) {
	cert, roots := certificate(t)
	for _, c := range []struct{ name, security, auth, user, password, want string }{
		{"tls plain", "tls", "PLAIN LOGIN", "u", "bon", ""},
		{"starttls login", "starttls", "LOGIN", "u", "bon", ""},
		{"starttls plain", "starttls", "PLAIN", "u", "bon", ""},
		{"sans rien", "none", "", "", "", ""},
		{"mot de passe refusé", "tls", "PLAIN", "u", "faux", "auth"},
		{"mot de passe refusé, login", "tls", "LOGIN", "u", "faux", "auth"},
		{"pas d'authentification proposée", "tls", "", "u", "bon", "auth"},
		{"méthode inconnue", "tls", "XOAUTH2", "u", "bon", "auth"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := &mailServer{security: c.security, auth: c.auth, cert: cert}
			e := &email{AlertEmail: store.AlertEmail{Host: "127.0.0.1", Port: s.start(t), Security: c.security, Username: c.user,
				From: "gw@a.fr", To: []string{"x@a.fr", "y@b.fr"}}, password: c.password, roots: roots}
			err := e.Send(t.Context(), "Gatewarden : blog à l'arrêt ✓", "é=1\n.\nfin", nil)
			if got := codeOf(t, err); got != c.want {
				t.Fatal(got, err)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.clear {
				t.Fatal("mot de passe envoyé en clair")
			}
			if c.want != "" {
				return
			}
			m, err := mail.ReadMessage(strings.NewReader(s.data))
			if err != nil || len(s.to) != 2 {
				t.Fatal(err, s.to)
			}
			subject, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
			body, _ := io.ReadAll(quotedprintable.NewReader(m.Body))
			if subject != "Gatewarden : blog à l'arrêt ✓" || strings.ReplaceAll(string(body), "\r\n", "\n") != "é=1\n.\nfin\n" {
				t.Fatalf("%q %q", subject, body)
			}
			for _, h := range []string{"Date", "Message-Id", "From", "To", "Auto-Submitted"} {
				if m.Header.Get(h) == "" {
					t.Error("en-tête absent :", h)
				}
			}
		})
	}
}

// TestSMTPFailures : chaque échec a sa cause, et le mot de passe ne part jamais en clair.
func TestSMTPFailures(t *testing.T) {
	cert, roots := certificate(t)
	send := func(t *testing.T, s *mailServer, security string, roots *x509.CertPool, to ...string) error {
		s.cert = cert
		e := &email{AlertEmail: store.AlertEmail{Host: "127.0.0.1", Port: s.start(t), Security: security, Username: "u", From: "gw@a.fr", To: to},
			password: "bon", roots: roots}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		return e.Send(ctx, "t", "b", &Message{})
	}
	t.Run("sans STARTTLS", func(t *testing.T) {
		s := &mailServer{security: "none", auth: "PLAIN"}
		if got := codeOf(t, send(t, s, "starttls", roots, "x@a.fr")); got != "tls" || s.clear {
			t.Fatal(got, s.clear)
		}
	})
	t.Run("en clair", func(t *testing.T) {
		s := &mailServer{security: "none", auth: "PLAIN LOGIN"}
		if got := codeOf(t, send(t, s, "none", roots, "x@a.fr")); got != "tls" || s.clear {
			t.Fatal(got, s.clear)
		}
	})
	t.Run("certificat inconnu", func(t *testing.T) {
		if got := codeOf(t, send(t, &mailServer{security: "tls"}, "tls", nil, "x@a.fr")); got != "certificate" {
			t.Fatal(got)
		}
	})
	t.Run("tls vers un port en clair", func(t *testing.T) {
		if got := codeOf(t, send(t, &mailServer{security: "none"}, "tls", roots, "x@a.fr")); got != "tls" {
			t.Fatal(got)
		}
	})
	t.Run("refus", func(t *testing.T) {
		if got := codeOf(t, send(t, &mailServer{security: "tls", auth: "PLAIN", refuse: []string{"x@"}}, "tls", roots, "x@a.fr")); got != "rejected" {
			t.Fatal(got)
		}
		// Un destinataire sur deux : le message part quand même, sans être répété sans fin.
		if err := send(t, &mailServer{security: "tls", auth: "PLAIN", refuse: []string{"x@"}}, "tls", roots, "x@a.fr", "y@a.fr"); err != nil {
			t.Fatal(err)
		}
		if got := codeOf(t, send(t, &mailServer{security: "tls", greeting: "554 non"}, "tls", roots, "x@a.fr")); got != "rejected" {
			t.Fatal(got)
		}
	})
	t.Run("port fermé", func(t *testing.T) {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		e := &email{AlertEmail: store.AlertEmail{Host: "127.0.0.1", Port: port, Security: "tls", From: "a@a.fr", To: []string{"b@b.fr"}}}
		if got := codeOf(t, e.Send(t.Context(), "t", "b", nil)); got != "refused" {
			t.Fatal(got)
		}
	})
	t.Run("muet", func(t *testing.T) {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		defer l.Close()
		for _, security := range []string{"tls", "none"} {
			e := &email{AlertEmail: store.AlertEmail{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Security: security, From: "a@a.fr", To: []string{"b@b.fr"}}}
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			if got := codeOf(t, e.Send(ctx, "t", "b", nil)); got != "timeout" {
				t.Error(security, got)
			}
			cancel()
		}
	})
}

// received est une requête reçue par un faux serveur.
type received struct {
	path, authorization, body string
}

// webServer répond status et retient les requêtes.
func webServer(t *testing.T, status int, header ...string) (*httptest.Server, func() []received) {
	var mu sync.Mutex
	var all []received
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		all = append(all, received{r.Method + " " + r.URL.Path, r.Header.Get("Authorization"), string(body)})
		mu.Unlock()
		if len(header) == 2 {
			w.Header().Set(header[0], header[1])
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(s.Close)
	return s, func() []received { mu.Lock(); defer mu.Unlock(); return slices.Clone(all) }
}

// TestNtfy : une panne passe avant un retour à la normale ; le jeton accompagne l'envoi.
func TestNtfy(t *testing.T) {
	s, got := webServer(t, 200)
	n := &ntfy{AlertNtfy: store.AlertNtfy{Server: s.URL, Topic: "gw-abc"}, token: "tk_1"}
	a := Alert{Problem: Problem{Kind: Target, Subject: "a.fr"}}
	for _, m := range []*Message{{New: []Alert{a}}, {Solved: []Alert{a}}, nil} {
		if err := n.Send(t.Context(), "Titre é", "corps", m); err != nil {
			t.Fatal(err)
		}
	}
	for i, r := range got() {
		var out struct {
			Topic, Title, Message string
			Priority              int
		}
		if json.Unmarshal([]byte(r.body), &out); out.Topic != "gw-abc" || out.Title != "Titre é" || out.Message != "corps" ||
			out.Priority != []int{4, 3, 3}[i] || r.path != "POST /" || r.authorization != "Bearer tk_1" {
			t.Errorf("%d %+v", i, r)
		}
	}
}

// TestWebhook : ce JSON est documenté, il ne change pas sans le dire.
func TestWebhook(t *testing.T) {
	s, got := webServer(t, 204)
	w := &webhook{url: s.URL + "/hook/SECRET", authorization: "Bearer x"}
	since := time.Date(2026, 12, 25, 13, 2, 0, 0, time.FixedZone("", 3600))
	broken := Alert{ID: 3, Problem: Problem{Kind: Target, Subject: "a.fr", Detail: "refused"}, Since: since}
	solved := Alert{ID: 2, Problem: Problem{Kind: WAF, Subject: "b.fr", Count: 120}, Since: since, Ended: since.Add(time.Hour)}
	w.Send(t.Context(), "T", "B", &Message{New: []Alert{broken}, Solved: []Alert{solved}})
	w.Send(t.Context(), "T", "B", &Message{Solved: []Alert{solved}})
	w.Send(t.Context(), "T", "B", nil)
	all := got()
	const want = `{"status":"problem","title":"T","text":"B","alerts":[` +
		`{"status":"new","kind":"target","subject":"a.fr","detail":"refused","count":0,"since":"2026-12-25T12:02:00Z","ended":null},` +
		`{"status":"solved","kind":"waf","subject":"b.fr","detail":"","count":120,"since":"2026-12-25T12:02:00Z","ended":"2026-12-25T13:02:00Z"}]}`
	if all[0].body != want || all[0].authorization != "Bearer x" || all[0].path != "POST /hook/SECRET" {
		t.Fatalf("%+v", all[0])
	}
	if !strings.HasPrefix(all[1].body, `{"status":"solved"`) || all[2].body != `{"status":"test","title":"T","text":"B","alerts":[]}` {
		t.Fatal(all[1:])
	}
}

// TestHTTPFailures : pas de redirection suivie, pas de réponse sans fin, et aucune
// erreur ne cite l'adresse.
func TestHTTPFailures(t *testing.T) {
	target, reached := webServer(t, 200)
	redirect, _ := webServer(t, 302, "Location", target.URL)
	forbidden, _ := webServer(t, 403)
	broken, _ := webServer(t, 500)
	secure := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer secure.Close()
	endless := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			if _, err := w.Write(make([]byte, 32<<10)); err != nil {
				return
			}
		}
	}))
	defer endless.Close()
	silent := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); <-r.Context().Done() }))
	defer silent.Close()
	closed := httptest.NewServer(nil)
	closed.Close()
	for _, c := range []struct{ name, url, want string }{
		{"redirection", redirect.URL, "rejected"},
		{"interdit", forbidden.URL, "auth"},
		{"erreur", broken.URL, "rejected"},
		{"certificat", secure.URL, "certificate"},
		{"https vers http", strings.Replace(target.URL, "http:", "https:", 1), "tls"},
		{"sans fin", endless.URL, ""},
		{"muet", silent.URL, "timeout"},
		{"fermé", closed.URL, "refused"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		err := (&webhook{url: c.url + "/SECRET"}).Send(ctx, "t", "b", nil)
		cancel()
		if got := codeOf(t, err); got != c.want {
			t.Errorf("%s : %q", c.name, got)
		}
		if err != nil && (strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "127.0.0.1")) {
			t.Error("adresse citée :", err)
		}
	}
	if len(reached()) != 0 {
		t.Error("redirection suivie")
	}
}

// TestHeartbeat : un simple GET.
func TestHeartbeat(t *testing.T) {
	s, got := webServer(t, 200)
	if err := beat(t.Context(), s.URL+"/ping"); err != nil || got()[0].path != "GET /ping" {
		t.Fatal(err, got())
	}
}

// TestOutbox : un envoi raté est repris de plus en plus rarement, jamais abandonné ; ce qui
// arrive entre-temps rejoint le message en attente, à jour.
func TestOutbox(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	o := &outbox{minute: time.Minute}
	a := Alert{Problem: Problem{Kind: Target, Subject: "a.fr"}, Since: now}
	b := Alert{Problem: Problem{Kind: Target, Subject: "b.fr"}, Since: now}
	fixed := a
	fixed.Ended = now.Add(time.Hour)
	if o.take(now) != nil {
		t.Fatal("rien à envoyer")
	}
	o.add(&Message{New: []Alert{a, b}})
	first := o.take(now)
	if first == nil || o.take(now) != nil {
		t.Fatal("deux envois à la fois")
	}
	o.add(&Message{Solved: []Alert{fixed}}) // arrivé pendant l'envoi
	o.done(now, false)
	var waits []int
	var m *Message
	for at := now; len(waits) < 5; at = at.Add(time.Minute) {
		if m = o.take(at); m != nil {
			waits = append(waits, int(at.Sub(now)/time.Minute))
			o.done(at, false)
		}
	}
	if sizes(m) != "1 0 1" || m.New[0].Subject != "b.fr" {
		t.Fatalf("%+v", m)
	}
	if want := []int{1, 6, 21, 81, 141}; !slices.Equal(waits, want) {
		t.Fatal(waits)
	}
	// Un rappel ne masque pas qu'on n'avait encore rien dit.
	o.add(&Message{Again: []Alert{b}})
	if m = o.take(now.Add(5 * time.Hour)); sizes(m) != "1 0 1" {
		t.Fatal(m)
	}
	// Rien n'est perdu, même après des jours sans pouvoir écrire.
	o.done(now.Add(25*time.Hour), false)
	o.add(&Message{New: []Alert{{Problem: Problem{Kind: Target, Subject: "c.fr"}, Since: now}}})
	if m = o.take(now.Add(49 * time.Hour)); sizes(m) != "2 0 1" {
		t.Fatal(m)
	}
	o.done(now.Add(49*time.Hour), true)
	if o.take(now.Add(60*time.Hour)) != nil {
		t.Fatal("envoyé deux fois")
	}
}

// TestSMTPEndless : un serveur qui parle sans fin ne remplit pas la mémoire.
func TestSMTPEndless(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var sent atomic.Int64
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for line := bytes.Repeat([]byte("a"), 64<<10); ; {
			n, err := c.Write(line)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	e := &email{AlertEmail: store.AlertEmail{Host: "127.0.0.1", Port: port, Security: SecurityNone, From: "a@b.fr", To: []string{"c@d.fr"}}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := e.Send(ctx, "t", "b", nil); err == nil || sent.Load() > 32<<20 {
		t.Fatal(err, sent.Load())
	}
}
