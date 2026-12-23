// Bouncer CrowdSec. run.sh exécute ces tests en trois passes, décrites par la
// variable CROWDSEC_PHASE : « allowed » (aucun bannissement), « banned » (l'adresse
// du conteneur de tests est bannie) et « down » (CrowdSec arrêté, Caddy redémarré).
package phase0

import (
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"
)

// crowdsecKey est la clé de test du bouncer, déclarée dans docker-compose.yml.
const crowdsecKey = "phase0-test-key"

// phase saute le test hors de la passe voulue.
func phase(t *testing.T, want string) {
	t.Helper()
	if os.Getenv("CROWDSEC_PHASE") != want {
		t.Skipf("réservé à la passe %q de run.sh", want)
	}
}

// expectStatus charge site.test derrière CrowdSec et attend, 5 s au plus, le
// statut voulu : le bouncer récupère les décisions périodiquement.
func expectStatus(t *testing.T, want int) {
	t.Helper()
	mustLoad(t, crowdsecConfig())
	c := newClient(t, false, nil)
	getEventually(t, c, "https://site.test/")
	eventually(t, 5*time.Second, func() error {
		resp, err := c.Get("https://site.test/")
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			return fmt.Errorf("statut %d, attendu %d", resp.StatusCode, want)
		}
		return nil
	})
}

// TestCrowdSecAllowed : sans bannissement, la requête passe.
func TestCrowdSecAllowed(t *testing.T) {
	phase(t, "allowed")
	expectStatus(t, http.StatusOK)
}

// TestCrowdSecBanned : une adresse bannie reçoit 403.
func TestCrowdSecBanned(t *testing.T) {
	phase(t, "banned")
	expectStatus(t, http.StatusForbidden)
}

// TestCrowdSecDownFailOpen : CrowdSec injoignable, le trafic continue de passer.
func TestCrowdSecDownFailOpen(t *testing.T) {
	phase(t, "down")
	expectStatus(t, http.StatusOK)
}

// TestCrowdSecDownLiveModeFailsClosed : sans le mode « streaming », chaque
// requête interroge CrowdSec ; s'il est injoignable, elle est refusée. C'est le
// moyen disponible pour l'option « bloquer si indisponible » du design.
func TestCrowdSecDownLiveModeFailsClosed(t *testing.T) {
	phase(t, "down")
	// Limite du module, constatée : le bouncer 0.15.2 avale l'erreur et laisse
	// passer (internal/core/decisions.go, retrieveDecision). Son option
	// enable_hard_fails arrête Caddy tout entier au lieu de refuser la requête.
	t.Skip("le bouncer 0.15.2 ne sait pas refuser quand CrowdSec est injoignable, voir RESULTS.md")
	cfg := crowdsecConfig()
	cfg["apps"].(map[string]any)["crowdsec"].(map[string]any)["enable_streaming"] = false
	mustLoad(t, cfg)
	// Le certificat interne existe déjà : la requête atteint le bouncer.
	resp, _ := getEventually(t, newClient(t, false, nil), "https://site.test/")
	if resp.StatusCode < 500 {
		t.Fatalf("statut %d, attendu un refus", resp.StatusCode)
	}
}

// crowdsecConfig protège site.test avec le bouncer, qui relit les décisions
// chaque seconde auprès de l'API locale de CrowdSec.
func crowdsecConfig() map[string]any {
	cfg := baseConfig([]any{proxyRoute("site.test", map[string]any{"handler": "crowdsec"})})
	cfg["apps"].(map[string]any)["crowdsec"] = map[string]any{
		"api_url":          "http://crowdsec:8080",
		"api_key":          crowdsecKey,
		"ticker_interval":  "1s",
		"enable_streaming": true,
	}
	return cfg
}
