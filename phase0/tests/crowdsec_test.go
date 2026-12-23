// Bouncer CrowdSec. run.sh exécute ces tests en trois passes, décrites par la
// variable CROWDSEC_PHASE : « allowed » (aucun bannissement), « banned » (l'adresse
// du conteneur de tests est bannie) et « down » (CrowdSec arrêté, Caddy redémarré).
package phase0

import (
	"fmt"
	"net"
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
	requireDown(t)
	expectStatus(t, http.StatusOK)
}

// requireDown saute le test hors de la passe « down », puis vérifie que
// CrowdSec est bien injoignable : sinon le test ne prouverait rien.
func requireDown(t *testing.T) {
	t.Helper()
	phase(t, "down")
	conn, err := net.DialTimeout("tcp", "crowdsec:8080", 2*time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("CrowdSec répond encore : la panne n'est pas simulée")
	}
}

// TestCrowdSecDownLiveModeFailsOpen : même sans le mode « streaming », où chaque
// requête interroge CrowdSec, une panne laisse passer. Le bouncer 0.15.2 avale
// l'erreur (internal/core/decisions.go, retrieveDecision) et son option
// enable_hard_fails arrête Caddy au lieu de refuser la requête. L'option
// « bloquer si indisponible » du design n'est donc pas disponible.
func TestCrowdSecDownLiveModeFailsOpen(t *testing.T) {
	requireDown(t)
	cfg := crowdsecConfig()
	cfg["apps"].(map[string]any)["crowdsec"].(map[string]any)["enable_streaming"] = false
	mustLoad(t, cfg)
	resp, _ := getEventually(t, newClient(t, false, nil), "https://site.test/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("statut %d : le bouncer refuse désormais, mettre RESULTS.md à jour", resp.StatusCode)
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
