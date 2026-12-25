package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"gatewarden/internal/store"
)

// maxReply borne ce qui est lu d'une réponse, dont rien ne sert.
const maxReply = 64 << 10

// call envoie une requête et vérifie que la réponse est un succès.
func call(ctx context.Context, method, url, authorization string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return &SendError{Code: CodeUnreachable}
	}
	req.Header.Set("User-Agent", "Gatewarden")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	client := http.Client{
		// Ni proxy de l'environnement, ni redirection : un secret ne va qu'à l'adresse saisie.
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return failure(ctx, err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, maxReply))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return &SendError{CodeAuth, resp.StatusCode}
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return &SendError{CodeRejected, resp.StatusCode}
	}
	return nil
}

// ntfy publie sur un sujet ntfy.
type ntfy struct {
	store.AlertNtfy
	token string
}

// Priorités de ntfy.
const (
	ntfyNormal = 3
	ntfyHigh   = 4 // sonne plus longtemps
)

// Send publie en JSON : un titre accentué ne passerait pas dans un en-tête.
func (n *ntfy) Send(ctx context.Context, title, body string, m *Message) error {
	out := map[string]any{"topic": n.Topic, "title": title, "message": body, "priority": ntfyNormal}
	if m != nil && len(m.New) > 0 {
		out["priority"] = ntfyHigh
	}
	data, err := json.Marshal(out)
	if err != nil {
		return err
	}
	authorization := ""
	if n.token != "" {
		authorization = "Bearer " + n.token
	}
	return call(ctx, http.MethodPost, n.Server, authorization, data)
}

// webhook poste du JSON à une adresse.
type webhook struct{ url, authorization string }

// webhookAlert est une alerte telle que le webhook la reçoit. Ce format est décrit dans
// docs/installation.md : des programmes en dépendent.
type webhookAlert struct {
	Status  string     `json:"status"` // new, ongoing ou solved
	Kind    string     `json:"kind"`
	Subject string     `json:"subject"`
	Detail  string     `json:"detail"`
	Count   int        `json:"count"`
	Since   time.Time  `json:"since"`
	Ended   *time.Time `json:"ended"` // null : en cours
}

// webhookBody est le corps envoyé.
type webhookBody struct {
	Status string         `json:"status"` // problem, solved ou test
	Title  string         `json:"title"`
	Text   string         `json:"text"`
	Alerts []webhookAlert `json:"alerts"`
}

// Send poste le message.
func (w *webhook) Send(ctx context.Context, title, body string, m *Message) error {
	out := webhookBody{Status: "test", Title: title, Text: body, Alerts: []webhookAlert{}}
	if m != nil {
		out.Status = "solved"
		if len(m.New)+len(m.Again) > 0 {
			out.Status = "problem"
		}
		for _, part := range []struct {
			status string
			list   []Alert
		}{{"new", m.New}, {"ongoing", m.Again}, {"solved", m.Solved}} {
			for _, a := range part.list {
				x := webhookAlert{Status: part.status, Kind: a.Kind, Subject: a.Subject, Detail: a.Detail, Count: a.Count, Since: a.Since.UTC().Truncate(time.Second)}
				if !a.Ended.IsZero() {
					ended := a.Ended.UTC().Truncate(time.Second)
					x.Ended = &ended
				}
				out.Alerts = append(out.Alerts, x)
			}
		}
	}
	data, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return call(ctx, http.MethodPost, w.url, w.authorization, data)
}

// heartbeat est l'adresse appelée tant que Gatewarden tourne : le service au bout
// prévient quand il n'entend plus rien.
type heartbeat string

// Send appelle l'adresse ; le message ne compte pas.
func (h heartbeat) Send(ctx context.Context, _, _ string, _ *Message) error {
	return beat(ctx, string(h))
}

// beat donne signe de vie à url.
func beat(ctx context.Context, url string) error { return call(ctx, http.MethodGet, url, "", nil) }
