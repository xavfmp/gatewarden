package e2e

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestMonitoring : sur l'image réelle, les visites d'un site se retrouvent dans /metrics,
// et le jeton n'ouvre que la supervision.
func TestMonitoring(t *testing.T) {
	s := login(t)
	scrape := func(path, token string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", admin+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	if status, _ := scrape("/metrics", "x"); status != 404 {
		t.Fatal("ouvert avant d'être demandé :", status)
	}
	const site = "mesures.test"
	s.create(t, hostFor(site, "internal", 8080))
	serves(t, internalRoots, site, false, 200, "HTTP/2.0")
	status, out := s.call(t, "POST", "/api/monitoring", nil)
	token, _ := out["token"].(string)
	if status != 200 || token == "" {
		t.Fatal(status, out)
	}
	count := regexp.MustCompile(`(?m)^gatewarden_requests_total\{site="mesures\.test",code="2xx"\} [1-9]`)
	eventually(t, 10*time.Second, func() error {
		if status, body := scrape("/metrics", token); status != 200 || !count.MatchString(body) || !strings.Contains(body, `gatewarden_certificate_expiry_timestamp_seconds{domain="mesures.test"} 1`) {
			return fmt.Errorf("%d %s", status, body)
		}
		return nil
	})
	if status, body := scrape("/api/v1/status", token); status != 200 || !strings.Contains(body, `"status":"`) {
		t.Fatal(status, body)
	}
	if status, _ := scrape("/api/hosts", token); status != 401 {
		t.Fatal("le jeton de supervision ouvre les réglages :", status)
	}
	if status, _ := s.call(t, "DELETE", "/api/monitoring", nil); status != 200 {
		t.Fatal(status)
	}
	if status, _ := scrape("/metrics", token); status != 404 {
		t.Fatal("jeton retiré encore valable :", status)
	}
}
