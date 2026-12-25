package alert

import (
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // fuseaux horaires, quelle que soit l'image

	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

const (
	maxURL        = 2000
	maxSecret     = 1000
	maxRecipients = 20
	maxThreshold  = 100_000
)

var (
	topicRE  = regexp.MustCompile(`^[-_A-Za-z0-9]{1,64}$`)
	headerRE = regexp.MustCompile(`^[ -~]*$`)
)

// validEmail accepte une adresse seule, sans nom ni caractère accentué : elle va telle
// quelle dans le dialogue SMTP et les en-têtes.
func validEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && len(s) <= 254 && headerRE.MatchString(s) && !strings.ContainsAny(s, " <>\"")
}

// validCall accepte une adresse http ou https à appeler.
func validCall(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.Fragment == "" && len(s) <= maxURL
}

// Check renvoie les saisies refusées. Seuls les canaux activés sont vérifiés.
func Check(a store.AlertSettings) []host.FieldError {
	var errs []host.FieldError
	add := func(field, code string) { errs = append(errs, host.FieldError{Field: field, Code: code}) }
	if _, ok := languages[a.Lang]; !ok {
		add("lang", "invalid")
	}
	if _, err := time.LoadLocation(a.Zone); err != nil || a.Zone == "Local" {
		add("zone", "invalid")
	}
	if slices.ContainsFunc(a.Off, func(kind string) bool { return !slices.Contains(Kinds, kind) }) {
		add("off", "invalid")
	}
	if a.WAFThreshold < 1 || a.WAFThreshold > maxThreshold {
		add("wafThreshold", "invalid_threshold")
	}
	if e := a.Email; e.Enabled {
		if !host.ValidTarget(e.Host) {
			add("email.host", "invalid_target")
		}
		if e.Port < 1 || e.Port > 65535 {
			add("email.port", "invalid_port")
		}
		switch {
		case e.Security != SecurityTLS && e.Security != SecuritySTARTTLS && e.Security != SecurityNone:
			add("email.security", "invalid")
		case e.Security == SecurityNone && e.Username != "":
			add("email.security", "clear_password")
		}
		if e.Username != "" && a.Secrets.Password == "" {
			add("email.password", "required")
		} else if len(e.Username) > maxSecret || len(a.Secrets.Password) > maxSecret {
			add("email.password", "invalid")
		}
		if !validEmail(e.From) {
			add("email.from", "invalid_email")
		}
		if len(e.To) == 0 {
			add("email.to", "required")
		} else if len(e.To) > maxRecipients || slices.ContainsFunc(e.To, func(s string) bool { return !validEmail(s) }) {
			add("email.to", "invalid_email")
		}
	}
	if n := a.Ntfy; n.Enabled {
		if u, err := url.Parse(n.Server); err != nil || !validCall(n.Server) || u.Path != "" || u.RawQuery != "" {
			add("ntfy.server", "invalid_call_url")
		}
		if !topicRE.MatchString(n.Topic) {
			add("ntfy.topic", "invalid_topic")
		}
		if len(a.Secrets.Token) > maxSecret || !headerRE.MatchString(a.Secrets.Token) {
			add("ntfy.token", "invalid_header")
		}
	}
	if a.Webhook.Enabled {
		if a.Secrets.WebhookURL == "" {
			add("webhook.url", "required")
		} else if !validCall(a.Secrets.WebhookURL) {
			add("webhook.url", "invalid_call_url")
		}
		if len(a.Secrets.Authorization) > maxSecret || !headerRE.MatchString(a.Secrets.Authorization) {
			add("webhook.authorization", "invalid_header")
		}
	}
	if a.Heartbeat.Enabled {
		if a.Secrets.HeartbeatURL == "" {
			add("heartbeat.url", "required")
		} else if !validCall(a.Secrets.HeartbeatURL) {
			add("heartbeat.url", "invalid_call_url")
		}
	}
	return errs
}
