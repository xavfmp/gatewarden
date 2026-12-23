// Débit maximal, lancé par ../throughput/run.sh qui fixe THROUGHPUT à
// « get-off », « get-on », « json-off » ou « json-on » (type de requête, WAF).
// Ignoré dans le banc ordinaire.
package phase0

import (
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestThroughput envoie des requêtes aussi vite que possible pendant 20 s
// (64 en parallèle, sur 8 connexions HTTP/2) et rapporte le débit et les latences.
func TestThroughput(t *testing.T) {
	scenario := os.Getenv("THROUGHPUT")
	if scenario == "" {
		t.Skip("réservé à throughput/run.sh")
	}
	kind, waf, _ := strings.Cut(scenario, "-")
	var handlers []any
	if waf == "on" {
		handlers = append(handlers, wafHandler())
	}
	route := proxyRoute("site.test", handlers...)
	// Par défaut Caddy ne garde que 32 connexions inactives par service : avec 64
	// requêtes en parallèle il en recrée sans cesse, jusqu'à épuiser les ports (502).
	chain := route["handle"].([]any)
	chain[len(chain)-1].(map[string]any)["transport"] = map[string]any{
		"protocol":   "http",
		"keep_alive": map[string]any{"max_idle_conns_per_host": 256},
	}
	mustLoad(t, baseConfig([]any{route}))

	clients := make([]*http.Client, 8)
	for i := range clients {
		clients[i] = newClient(t, false, nil)
		getEventually(t, clients[i], "https://site.test/")
	}
	// Un corps JSON d'environ 2 Kio, taille courante pour une API.
	body := `{"q":"` + strings.Repeat("recette de tarte ", 120) + `"}`

	var (
		mu        sync.Mutex
		wg        sync.WaitGroup
		latencies []time.Duration
		errors    int
	)
	start := time.Now()
	deadline := start.Add(20 * time.Second)
	for worker := range 64 {
		c := clients[worker%len(clients)]
		wg.Add(1)
		go func() {
			defer wg.Done()
			var mine []time.Duration
			failed := 0
			for time.Now().Before(deadline) {
				var req *http.Request
				if kind == "json" {
					req, _ = http.NewRequest("POST", "https://site.test/", strings.NewReader(body))
					req.Header.Set("Content-Type", "application/json")
				} else {
					req, _ = http.NewRequest("GET", "https://site.test/?page=2&q=recette+de+tarte", nil)
				}
				req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0")
				req.Header.Set("Accept", "text/html")
				sent := time.Now()
				resp, err := c.Do(req)
				if err != nil {
					t.Logf("erreur : %v", err)
					failed++
					continue
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Logf("statut %d", resp.StatusCode)
					failed++
				}
				mine = append(mine, time.Since(sent))
			}
			mu.Lock()
			defer mu.Unlock()
			latencies = append(latencies, mine...)
			errors += failed
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	slices.Sort(latencies)
	t.Logf("RESULTAT %s : %.0f req/s, p50 %v, p99 %v, erreurs %d", scenario,
		float64(len(latencies))/elapsed.Seconds(),
		latencies[len(latencies)/2].Round(100*time.Microsecond),
		latencies[len(latencies)*99/100].Round(100*time.Microsecond), errors)
	if errors > 0 {
		t.Errorf("%d erreurs", errors)
	}
}
