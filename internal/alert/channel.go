package alert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"strings"
	"syscall"
	"time"

	"gatewarden/internal/store"
)

// sendDelay borne un envoi, connexion comprise.
const sendDelay = 15 * time.Second

// Canaux, tels que l'API les nomme.
const (
	EmailChannel     = "email"
	NtfyChannel      = "ntfy"
	WebhookChannel   = "webhook"
	HeartbeatChannel = "heartbeat" // signe de vie : pas un canal, mais il s'essaie comme eux
)

// Channel envoie un message. m est nil pour un essai. L'erreur est une *SendError.
type Channel interface {
	Send(ctx context.Context, title, body string, m *Message) error
}

// Causes d'un envoi raté, traduites par l'interface.
const (
	CodeAuth        = "alert_auth"        // identifiants refusés
	CodeRefused     = "alert_refused"     // rien n'écoute sur ce port
	CodeTLS         = "alert_tls"         // pas de chiffrement possible
	CodeCertificate = "alert_certificate" // certificat du serveur non valide
	CodeTimeout     = "alert_timeout"
	CodeUnreachable = "alert_unreachable" // nom introuvable, ou autre échec du réseau
	CodeRejected    = "alert_rejected"    // le serveur a répondu non
)

// SendError dit pourquoi un envoi a échoué, sans citer ni l'adresse ni un secret : les
// messages des bibliothèques le font.
type SendError struct {
	Code   string
	Status int // réponse du serveur ; 0 : aucune
}

// Error est écrite dans les journaux.
func (e *SendError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("envoi impossible : %s (%d)", e.Code, e.Status)
	}
	return "envoi impossible : " + e.Code
}

// failure traduit err en *SendError.
func failure(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var known *SendError
	if errors.As(err, &known) {
		return known
	}
	var reply *textproto.Error
	if errors.As(err, &reply) {
		switch reply.Code {
		case 530, 534, 535, 538:
			return &SendError{CodeAuth, reply.Code}
		}
		return &SendError{CodeRejected, reply.Code}
	}
	var network net.Error
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var verification *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return &SendError{Code: CodeTimeout}
	case errors.As(err, &verification), errors.As(err, &authority):
		return &SendError{Code: CodeCertificate}
	case errors.As(err, &record), errors.As(err, &alert), strings.Contains(err.Error(), "HTTP response to HTTPS client"),
		strings.Contains(err.Error(), "tls: "):
		return &SendError{Code: CodeTLS}
	case errors.Is(err, syscall.ECONNREFUSED):
		return &SendError{Code: CodeRefused}
	}
	return &SendError{Code: CodeUnreachable}
}

// channels renvoie les canaux réglés et activés de s.
func channels(s store.AlertSettings) map[string]Channel {
	out := map[string]Channel{}
	for name, on := range map[string]bool{EmailChannel: s.Email.Enabled, NtfyChannel: s.Ntfy.Enabled, WebhookChannel: s.Webhook.Enabled} {
		if on {
			out[name] = channel(s, name)
		}
	}
	return out
}

// channel renvoie le canal name de s, ou nil s'il n'existe pas.
func channel(s store.AlertSettings, name string) Channel {
	switch name {
	case EmailChannel:
		return &email{AlertEmail: s.Email, password: s.Secrets.Password}
	case NtfyChannel:
		return &ntfy{AlertNtfy: s.Ntfy, token: s.Secrets.Token}
	case WebhookChannel:
		return &webhook{url: s.Secrets.WebhookURL, authorization: s.Secrets.Authorization}
	case HeartbeatChannel:
		return heartbeat(s.Secrets.HeartbeatURL)
	}
	return nil
}

// Test envoie un essai par le canal name de s.
func Test(ctx context.Context, s store.AlertSettings, name string) error {
	c := channel(s, name)
	if c == nil {
		return errors.New("canal inconnu")
	}
	ctx, cancel := context.WithTimeout(ctx, sendDelay)
	defer cancel()
	text := speak(s.Lang).test
	return c.Send(ctx, text[0], text[1], nil)
}

// outbox garde ce qu'un canal n'a pas encore pu envoyer. Le service la protège.
type outbox struct {
	minute  time.Duration
	waiting *Message
	sending *Message  // confié à un envoi en cours
	tries   int       // échecs de suite
	next    time.Time // pas d'essai avant
	// stale sont les alertes closes en silence depuis : les annoncer serait faux.
	stale map[alertKey]bool
}

// retries sont les attentes après chaque échec, en minutes ; la dernière se répète.
var retries = []int{1, 5, 15, hourMinutes}

// add ajoute m à ce qui attend.
func (o *outbox) add(m *Message) { o.waiting = merge(o.waiting, m) }

// take renvoie ce qu'il faut envoyer à now, ou nil. done doit suivre.
func (o *outbox) take(now time.Time) *Message {
	if o.sending != nil || o.waiting == nil {
		return nil
	}
	// next est aussi oublié si l'horloge a reculé : il serait trop loin.
	// Une demi-minute de tolérance : les tours ne sont pas réguliers à la milliseconde.
	if now.Add(o.minute/2).Before(o.next) && o.next.Sub(now) <= time.Duration(hourMinutes)*o.minute {
		return nil
	}
	m := o.waiting.without(o.stale)
	o.waiting, o.stale = nil, nil
	if len(m.all()) == 0 {
		return nil
	}
	o.sending = m
	return m
}

// forget retire list de ce qui attend, ou reviendrait attendre après un échec.
func (o *outbox) forget(list []Alert) {
	if o.waiting == nil && o.sending == nil {
		return
	}
	if o.stale == nil {
		o.stale = map[alertKey]bool{}
	}
	for _, a := range list {
		o.stale[keyOf(a)] = true
	}
}

// maxSolved borne les retours à la normale gardés pour un canal en panne ; les problèmes
// en cours le sont déjà par leur nombre.
const maxSolved = 100

// done note le résultat de l'envoi. Un message qui ne part pas attend, tenu à jour, aussi
// longtemps qu'il le faut.
func (o *outbox) done(now time.Time, sent bool) {
	last := o.sending
	o.sending = nil
	if sent {
		o.tries, o.next = 0, time.Time{}
		return
	}
	o.next = now.Add(time.Duration(retries[min(o.tries, len(retries)-1)]) * o.minute)
	o.tries++
	if o.waiting == nil {
		o.waiting = last
	} else {
		o.waiting = merge(last, o.waiting)
	}
	if n := len(o.waiting.Solved); n > maxSolved {
		m := *o.waiting // peut-être partagé avec un autre canal
		m.Solved = m.Solved[n-maxSolved:]
		o.waiting = &m
	}
}
