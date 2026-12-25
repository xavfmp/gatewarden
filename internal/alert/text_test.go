package alert

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestText : un titre d'une ligne, un corps qui dit quoi et depuis quand, dans les deux
// langues et à l'heure de l'administrateur.
func TestText(t *testing.T) {
	paris, _ := time.LoadLocation("Europe/Paris")
	at := time.Date(2026, 12, 25, 13, 2, 0, 0, time.UTC)
	target := Alert{Problem: Problem{Kind: Target, Subject: "blog.fr", Detail: "refused"}, Since: at}
	errors := Alert{Problem: Problem{Kind: Errors, Subject: "shop.fr", Count: 42}, Since: at, Unstable: true}
	solved := target
	solved.Ended = at.Add(18 * time.Minute)
	for _, c := range []struct {
		m           Message
		lang        string
		title, body string
	}{
		{Message{New: []Alert{target}}, "fr", "Gatewarden : blog.fr ne répond plus", "blog.fr ne répond plus (connexion refusée), depuis le 25/12 à 14:02"},
		{Message{New: []Alert{target}}, "en", "Gatewarden: blog.fr is not responding", "blog.fr is not responding (connection refused), since 25 Dec 14:02"},
		{Message{Solved: []Alert{solved}}, "fr", "Gatewarden : blog.fr répond de nouveau", "blog.fr répond de nouveau (du 25/12 à 14:02 au 25/12 à 14:20)"},
		{Message{Again: []Alert{target}}, "fr", "Gatewarden : toujours en cours : blog.fr ne répond plus", "Toujours en cours :\n- blog.fr ne répond plus"},
		{Message{New: []Alert{target, errors}, Solved: []Alert{solved}}, "fr", "Gatewarden : 2 problèmes, 1 réglé", "shop.fr : 42 erreurs en 10 minutes, depuis le 25/12 à 14:02 (instable"},
		{Message{New: []Alert{target, errors}, Solved: []Alert{solved}}, "en", "Gatewarden: 2 problems, 1 solved", "Solved:\n- blog.fr"},
		{Message{Solved: []Alert{solved, solved}}, "fr", "Gatewarden : 2 réglés", "Réglé :\n- "},
	} {
		title, body := c.m.Text(c.lang, paris)
		if title != c.title || !strings.Contains(body, c.body) {
			t.Errorf("titre %q\n%s", title, body)
		}
	}
	if _, body := (&Message{New: []Alert{target}}).Text("fr", time.UTC); !strings.Contains(body, "13:02 UTC") {
		t.Error(body)
	}
}

// TestTextEveryKind : chaque sorte a son texte, au début comme à la fin, dans les deux langues.
func TestTextEveryKind(t *testing.T) {
	seen := map[string]bool{}
	for _, lang := range []string{"fr", "en"} {
		for _, kind := range Kinds {
			a := Alert{Problem: Problem{Kind: kind, Subject: "a.fr", Count: 1}, Since: time.Now()}
			for _, m := range []Message{{New: []Alert{a}}, {Solved: []Alert{a}}} {
				title, _ := m.Text(lang, time.UTC)
				if seen[title] || strings.Contains(title, "%!") || strings.HasSuffix(title, ": ") {
					t.Errorf("%q", title)
				}
				seen[title] = true
			}
		}
	}
}

// TestTextHostile : ni saut de ligne ni caractère de commande ; un long message est coupé.
func TestTextHostile(t *testing.T) {
	m := Message{New: []Alert{{Problem: Problem{Kind: Connector, Subject: "nas\r\nBcc: x@y.fr\u202e"}}}}
	title, body := m.Text("fr", time.UTC)
	if strings.ContainsAny(title, "\r\n\u202e") || strings.Contains(body, "\nBcc") {
		t.Fatalf("%q %q", title, body)
	}
	for i := range 300 {
		m.New = append(m.New, Alert{Problem: Problem{Kind: Target, Subject: fmt.Sprintf("site%d.exemple.fr", i)}})
	}
	if _, body = m.Text("fr", time.UTC); len(body) > maxBody || !strings.Contains(body, "autres") {
		t.Fatal(len(body), body[len(body)-80:])
	}
}
