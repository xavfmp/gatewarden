package waf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// read donne à un collecteur le journal relevé dans testdata.
func read(t *testing.T) ([]Event, string) {
	t.Helper()
	data, err := os.ReadFile("testdata/caddy.log")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	c := NewCollector(500, &out)
	c.Write(data)
	return c.Recent(), out.String()
}

// ids renvoie les numéros des règles de e.
func ids(e Event) (out []int) {
	for _, r := range e.Rules {
		out = append(out, r.ID)
	}
	return out
}

// TestParse : les requêtes d'un vrai journal, de la plus récente à la plus
// ancienne, sans les règles qui ne font que compter.
func TestParse(t *testing.T) {
	events, _ := read(t)
	var got []string
	for _, e := range events {
		got = append(got, fmt.Sprint(e.Host, " ", e.Path, " ", e.Blocked, " ", ids(e)))
		if e.IP != "127.0.0.1" || len(e.Ref) != 16 || time.Unix(e.At, 0).Year() != 2026 {
			t.Errorf("%+v", e)
		}
	}
	hostile := "/%0a%22%5D%20%5Bid%20%22999%22%5D/"
	want := []string{
		"obs.fr /etc/passwd false [930100 930110 930120 932160]",
		"bl.fr " + hostile + " true [921190]",
		"bl.fr /y true [200002]",
		"bl.fr /x true [1001]",
		"bl.fr / true [942100]",
		"obs.fr " + hostile + " false [921190 942100]",
		"obs.fr /y false [200002]",
		"obs.fr /x false [1001]",
		"obs.fr / false [942100]",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s\nattendu\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if r := events[8].Rules[0]; r.Message != "SQL Injection Attack Detected via libinjection" || r.Target != "ARGS:q" {
		t.Errorf("%+v", r)
	}
}

// ruleLine écrit une ligne de règle comme Coraza, avec les données du visiteur.
func ruleLine(id int, ref, message, data, uri string) string {
	msg := fmt.Sprintf(`[client "192.0.2.1"] Coraza: Warning. %s [file "f"] [line "1"] [id "%d"] [rev ""] [msg %q] [data %q] [severity "critical"] [hostname ""] [uri %q] [unique_id %q]`, message, id, message, data, uri, ref)
	line, _ := json.Marshal(map[string]any{"level": "error", "ts": 1798097172.5, "logger": "http.handlers.waf", "msg": msg})
	return string(line) + "\n"
}

// TestHostileLog : ce qu'envoie un visiteur ne change ni la règle, ni la
// référence, ni le site, et n'est recopié nulle part.
func TestHostileLog(t *testing.T) {
	fake := ` [file "x"] [id "999"] [data "faux.fr"] [unique_id "FAUX"]` + "\n" + `{"logger":"http.handlers.waf","msg":"WAF rule violation detected","unique_id":"FAUX2"}`
	var out bytes.Buffer
	c := NewCollector(10, &out)
	c.Write([]byte(ruleLine(942100, "vrai", "Injection "+fake, "Matched Data: x found within ARGS:motdepasse: ' OR 1=1 secret-xyz"+fake, "/a?motdepasse=secret-xyz"+fake)))
	c.Write([]byte(ruleLine(942101, "vrai", "Autre", "Matched Data: secret-xyz found within ARGS:"+fake+": secret-xyz", "/a")))
	c.Write([]byte(ruleLine(1003, "vrai", "Gatewarden site", "Site.FR:443", "/a;jeton=secret-xyz?motdepasse=secret-xyz")))
	events := c.Recent()
	if len(events) != 1 {
		t.Fatalf("%+v", events)
	}
	e := events[0]
	if e.Ref != "vrai" || e.Host != "site.fr" || e.Path != "/a" || e.Blocked || !reflect.DeepEqual(ids(e), []int{942100, 942101}) || e.Rules[0].Target != "ARGS:motdepasse" || e.Rules[1].Target != "ARGS" {
		t.Errorf("%+v", e)
	}
	data, _ := json.Marshal(events)
	for name, text := range map[string]string{"événements": string(data), "journal": out.String()} {
		if strings.Contains(text, "secret-xyz") {
			t.Errorf("secret dans %s : %s", name, text)
		}
	}
	// Un nom d'hôte impossible n'est pas repris.
	c.Write([]byte(ruleLine(942100, "r2", "m", "", "/")))
	c.Write([]byte(ruleLine(1003, "r2", "Gatewarden site", "<b>x</b>", "/")))
	if e := c.Recent()[0]; e.Ref != "r2" || e.Host != "" {
		t.Errorf("%+v", e)
	}
}

// TestCollectorOutput : une ligne par requête signalée ; les autres journaux de
// Caddy passent tels quels.
func TestCollectorOutput(t *testing.T) {
	var out bytes.Buffer
	c := NewCollector(10, &out)
	other := `{"level":"error","logger":"tls.obtain","msg":"could not get certificate"}` + "\n"
	info := `{"level":"info","logger":"http.handlers.waf","msg":"reusing existing WAF instance from pool"}` + "\n"
	failed := `{"level":"error","logger":"http.handlers.waf","msg":"Failed to process request body","tx_id":"r","error":"secret-xyz"}` + "\n"
	long := `{"level":"error","logger":"http.handlers.waf","msg":"secret-xyz` + strings.Repeat("x", 1<<20) + "\n"
	longOther := `{"level":"error","logger":"autre","msg":"début` + strings.Repeat("x", 1<<20) + "\n"
	c.Write([]byte(other + info + failed + long + longOther + "texte libre\n" + ruleLine(942100, "r", "m", "", "/") + ruleLine(1003, "r", "Gatewarden site", "a.fr", "/")))
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 5 || lines[0]+"\n" != other || lines[1]+"\n" != info || !strings.Contains(lines[2], "début") || lines[3] != "texte libre" {
		t.Fatalf("%.300q", lines)
	}
	var line struct {
		Msg, Ref, Site string
		Rules          []int
	}
	if json.Unmarshal([]byte(lines[4]), &line) != nil || line.Ref != "r" || line.Site != "a.fr" || !reflect.DeepEqual(line.Rules, []int{942100}) {
		t.Fatal(lines[4])
	}
}

// TestCollectorBounded : la mémoire est bornée, requêtes incomplètes comprises,
// et les écritures simultanées sont permises.
func TestCollectorBounded(t *testing.T) {
	c := NewCollector(50, &bytes.Buffer{})
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 2000 {
				ref := fmt.Sprintf("%d-%d", g, i)
				line := ruleLine(942100, ref, "m", "", "/")
				if i%2 == 0 { // les autres n'ont jamais de suite
					line += ruleLine(1003, ref, "Gatewarden site", "a.fr", "/")
				}
				c.Write([]byte(line))
				c.Recent()
			}
		}()
	}
	wg.Wait()
	if n := len(c.Recent()); n != 50 {
		t.Errorf("%d événements", n)
	}
	if len(c.pending) > maxPending || len(c.order) > maxPending {
		t.Errorf("%d requêtes en attente, %d dans la file", len(c.pending), len(c.order))
	}
	for range 200 {
		c.Write([]byte(ruleLine(942100, "seul", fmt.Sprint(len(c.pending), time.Now()), "", "/")))
	}
	if p := c.pending["seul"]; len(p.Rules) > maxRules {
		t.Errorf("%d règles", len(p.Rules))
	}
}

// TestCounts : le total de 24 h compte au-delà des événements gardés et oublie
// les plus anciens.
func TestCounts(t *testing.T) {
	c := NewCollector(2, &bytes.Buffer{})
	at := time.Unix(1798097172, 0)
	for i := range 5 {
		ref := fmt.Sprint(i)
		c.Write([]byte(ruleLine(942100, ref, "m", "", "/")))
		if i < 3 {
			c.Write([]byte(`{"ts":1798097172.5,"logger":"http.handlers.waf","msg":"WAF rule violation detected","hostname":"a.fr","uri":"/","client_ip":"192.0.2.1","unique_id":"` + ref + `","rule_id":949110}` + "\n"))
		}
		c.Write([]byte(ruleLine(1003, ref, "Gatewarden site", "a.fr", "/")))
	}
	if blocked, observed := c.Counts(at.Add(time.Hour)); blocked != 3 || observed != 2 {
		t.Error(blocked, observed)
	}
	if blocked, observed := c.Counts(at.Add(25 * time.Hour)); blocked != 0 || observed != 0 {
		t.Error(blocked, observed)
	}
	if e := c.Recent(); len(e) != 2 || e[0].Ref != "4" {
		t.Errorf("%+v", e)
	}
}

// TestOnEvent : chaque requête signalée est transmise une fois, complète.
func TestOnEvent(t *testing.T) {
	c := NewCollector(100, &bytes.Buffer{})
	got := map[string]Event{}
	c.OnEvent = func(e Event) {
		if _, twice := got[e.Ref]; twice {
			t.Error("deux fois", e.Ref)
		}
		got[e.Ref] = e
	}
	data, err := os.ReadFile("testdata/caddy.log")
	if err != nil {
		t.Fatal(err)
	}
	c.Write(data)
	events := c.Recent()
	if len(got) != len(events) || len(events) == 0 {
		t.Fatal(len(got), len(events))
	}
	for _, e := range events {
		if !reflect.DeepEqual(got[e.Ref], e) {
			t.Errorf("%+v, attendu %+v", got[e.Ref], e)
		}
	}
}

// TestMediaType : ce que le visiteur annonce n'est gardé que s'il ressemble à un type.
func TestMediaType(t *testing.T) {
	for in, want := range map[string]string{
		"image/jpeg":                          "image/jpeg",
		"Image/SVG+XML ; q=secret":            "image/svg+xml",
		"":                                    "",
		"secret":                              "",
		"a/b c":                               "",
		"text/<script>":                       "",
		"a/" + strings.Repeat("b", maxTarget): "",
	} {
		if got := mediaType(in); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
}
