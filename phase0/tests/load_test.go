// Charge : surcoût du WAF à débit constant.
package phase0

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// measure envoie rps requêtes par seconde vers https://site.test/ pendant d et
// renvoie les latences médiane et au 99e centile, et le nombre d'erreurs
// (échec réseau ou statut différent de 200). La configuration doit être chargée.
func measure(t *testing.T, rps int, d time.Duration) (p50, p99 time.Duration, errors int) {
	t.Helper()
	c := newClient(t, false, nil)
	getEventually(t, c, "https://site.test/")
	var (
		mu        sync.Mutex
		wg        sync.WaitGroup
		latencies []time.Duration
	)
	tick := time.NewTicker(time.Second / time.Duration(rps))
	defer tick.Stop()
	for i := 0; i < int(d.Seconds())*rps; i++ {
		<-tick.C
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Une requête avec paramètres et en-têtes courants, à analyser par le WAF.
			req, _ := http.NewRequest("GET", "https://site.test/?page=2&q=recette+de+tarte", nil)
			req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0")
			req.Header.Set("Accept", "text/html")
			start := time.Now()
			resp, err := c.Do(req)
			ok := err == nil && resp.StatusCode == http.StatusOK
			if err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			elapsed := time.Since(start)
			mu.Lock()
			defer mu.Unlock()
			latencies = append(latencies, elapsed)
			if !ok {
				errors++
			}
		}()
	}
	wg.Wait()
	slices.Sort(latencies)
	return latencies[len(latencies)/2], latencies[len(latencies)*99/100], errors
}

// TestWAFOverhead : à 200 requêtes/s, le WAF n'ajoute pas plus de 10 ms au 99e
// centile et ne provoque aucune erreur.
func TestWAFOverhead(t *testing.T) {
	var p99 [2]time.Duration
	for i, handlers := range [][]any{nil, {wafHandler()}} {
		mustLoad(t, baseConfig([]any{proxyRoute("site.test", handlers...)}))
		p50, high, errs := measure(t, 200, 30*time.Second)
		p99[i] = high
		t.Logf("WAF=%t : p50 %v, p99 %v, erreurs %d", i == 1, p50, high, errs)
		if errs > 0 {
			t.Errorf("%d erreurs", errs)
		}
	}
	if extra := p99[1] - p99[0]; extra > 10*time.Millisecond {
		t.Errorf("surcoût p99 : %v", extra)
	}
}

// TestWAFBodyCost mesure le temps de réponse pour un corps de type autorisé, et
// vérifie qu'il est accepté. Coraza 3.8.2 n'applique pas
// SecRequestBodyNoFilesLimit : seul SecRequestBodyLimit borne ces corps.
func TestWAFBodyCost(t *testing.T) {
	c := loadWAF(t)
	c.Timeout = 2 * time.Minute
	for _, size := range []int{116 << 10, 1 << 20} {
		text := strings.Repeat("bonjour le monde ", size/17)
		for contentType, body := range map[string]string{
			"application/x-www-form-urlencoded": "q=" + text,
			"application/json":                  `{"q":"` + text + `"}`,
		} {
			start := time.Now()
			resp, err := c.Post("https://site.test/", contentType, strings.NewReader(body))
			code := status(t, resp, err)
			t.Logf("%s, %d Kio : statut %d en %v", contentType, len(body)>>10, code, time.Since(start))
			if code != http.StatusOK {
				t.Errorf("%s : corps refusé (%d), la mesure ne vaut rien", contentType, code)
			}
			// Sans coraza-wasilibs, 1 Mio prend plus de 5 s.
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("%s : %v, l'accélérateur du WAF est-il présent ?", contentType, d)
			}
		}
	}
}
