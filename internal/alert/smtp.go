package alert

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"gatewarden/internal/store"
)

// Chiffrements d'une connexion SMTP.
const (
	SecurityTLS      = "tls"      // dès la connexion, port 465
	SecuritySTARTTLS = "starttls" // exigé, port 587
	SecurityNone     = "none"     // relais local, sans mot de passe
)

// email envoie par SMTP.
type email struct {
	store.AlertEmail
	password string
	roots    *x509.CertPool // autorités ; nil : celles du système
}

// maxSMTP borne ce qu'un serveur SMTP peut répondre en tout, négociation TLS comprise.
const maxSMTP = 1 << 20

// bounded est une connexion dont on ne lit pas plus de left octets : net/smtp garderait en
// mémoire une ligne sans fin.
type bounded struct {
	net.Conn
	left int
}

func (b *bounded) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, &SendError{Code: CodeRejected}
	}
	n, err := b.Conn.Read(p[:min(len(p), b.left)])
	b.left -= n
	return n, err
}

// Send envoie un e-mail à tous les destinataires.
func (e *email) Send(ctx context.Context, title, body string, m *Message) error {
	return failure(ctx, e.send(ctx, title, body, m == nil))
}

// send est Send, avec l'erreur d'origine. Pour un essai, un seul destinataire refusé est
// un échec ; sinon, le message part à ceux qui restent.
func (e *email) send(ctx context.Context, title, body string, test bool) error {
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(e.Host, strconv.Itoa(e.Port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	// Sous TLS, pas autour : net/smtp doit reconnaître une connexion chiffrée.
	conn = &bounded{Conn: conn, left: maxSMTP}
	config := &tls.Config{ServerName: e.Host, RootCAs: e.roots, MinVersion: tls.VersionTLS12}
	if e.Security == SecurityTLS {
		secure := tls.Client(conn, config)
		if err := secure.HandshakeContext(ctx); err != nil {
			return err
		}
		conn = secure
	}
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		return err
	}
	defer c.Close()
	if e.Security == SecuritySTARTTLS {
		// Un serveur, ou quelqu'un entre les deux, qui n'en propose pas ne reçoit rien.
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return &SendError{Code: CodeTLS}
		}
		if err := c.StartTLS(config); err != nil {
			return err
		}
	}
	if e.Username != "" {
		if _, secure := c.TLSConnectionState(); !secure {
			return &SendError{Code: CodeTLS}
		}
		_, methods := c.Extension("AUTH")
		auth := e.auth(strings.Fields(strings.ToUpper(methods)))
		if auth == nil {
			return &SendError{Code: CodeAuth}
		}
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(e.From); err != nil {
		return err
	}
	accepted, refusal := 0, error(nil)
	for _, to := range e.To {
		if err := c.Rcpt(to); err != nil {
			refusal = err
			continue
		}
		accepted++
	}
	if accepted == 0 || test && refusal != nil {
		return refusal
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(e.message(title, body, time.Now())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	c.Quit() // le message est accepté : la suite ne compte plus
	return nil
}

// auth choisit une méthode parmi celles du serveur, ou nil.
func (e *email) auth(methods []string) smtp.Auth {
	for _, m := range methods {
		if m == "PLAIN" {
			return smtp.PlainAuth("", e.Username, e.password, e.Host)
		}
	}
	for _, m := range methods {
		if m == "LOGIN" {
			return &loginAuth{e.Username, e.password}
		}
	}
	return nil
}

// loginAuth est la méthode LOGIN, que net/smtp ne connaît pas et que certains
// fournisseurs sont les seuls à proposer. La connexion est déjà chiffrée.
type loginAuth struct{ username, password string }

// Start annonce la méthode.
func (a *loginAuth) Start(*smtp.ServerInfo) (string, []byte, error) { return "LOGIN", nil, nil }

// Next répond aux deux questions, le nom puis le mot de passe.
func (a *loginAuth) Next(question []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch q := strings.ToLower(string(question)); {
	case strings.HasPrefix(q, "user"):
		return []byte(a.username), nil
	case strings.HasPrefix(q, "pass"):
		return []byte(a.password), nil
	}
	return nil, errors.New("question inattendue du serveur SMTP")
}

// message écrit l'e-mail complet, en ASCII quel que soit le texte.
func (e *email) message(title, body string, now time.Time) []byte {
	_, domain, _ := strings.Cut(e.From, "@")
	var out bytes.Buffer
	for _, h := range [][2]string{
		{"From", "Gatewarden <" + e.From + ">"},
		{"To", strings.Join(e.To, ", ")},
		{"Subject", mime.QEncoding.Encode("utf-8", title)},
		{"Date", now.Format(time.RFC1123Z)},
		{"Message-ID", fmt.Sprintf("<%s@%s>", rand.Text(), domain)},
		{"Auto-Submitted", "auto-generated"}, // pas de réponse automatique en retour
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
	} {
		fmt.Fprintf(&out, "%s: %s\r\n", h[0], h[1])
	}
	out.WriteString("\r\n")
	w := quotedprintable.NewWriter(&out)
	w.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n") + "\r\n"))
	w.Close()
	return out.Bytes()
}
