package api

import (
	"testing"
	"time"

	"gatewarden/internal/certs"
)

// TestCertificateStates : état d'un certificat selon sa date et les échecs.
func TestCertificateStates(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	day := 24 * time.Hour
	cert := func(life, left time.Duration) *certs.Info {
		return &certs.Info{NotBefore: now.Add(left - life), NotAfter: now.Add(left), Written: now.Add(left - life)}
	}
	for name, tc := range map[string]struct {
		cert     *certs.Info
		failedAt time.Time
		want     string
	}{
		"absent":                {nil, time.Time{}, "pending"},
		"échec sans certificat": {nil, now, "failed"},
		"valide":                {cert(90*day, 40*day), time.Time{}, "valid"},
		"bientôt":               {cert(90*day, 10*day), time.Time{}, "expiring"},
		"expiré":                {cert(90*day, -day), time.Time{}, "expired"},
		"interne sain":          {cert(12*time.Hour, 5*time.Hour), time.Time{}, "valid"},
		"interne en retard":     {cert(12*time.Hour, time.Hour), time.Time{}, "expiring"},
		"renouvellement raté":   {cert(90*day, 20*day), now.Add(-time.Hour), "failed"},
		"ancien échec":          {cert(90*day, 89*day), now.Add(-2 * day), "valid"},
	} {
		if got := certState(tc.cert, tc.failedAt, now); got != tc.want {
			t.Errorf("%s : %s, attendu %s", name, got, tc.want)
		}
	}
}

// failures simule le collecteur d'erreurs.
type failures map[string]string

// Error rend l'échec du domaine, daté d'aujourd'hui.
func (f failures) Error(d string, _ bool) (string, time.Time, bool) {
	msg, ok := f[d]
	return msg, time.Now(), ok
}

// TestCertificatesAPI : un certificat par nom servi en HTTPS par un hôte actif.
func TestCertificatesAPI(t *testing.T) {
	c, _, s, _ := signedIn(t)
	c.h = NewRouter(s, RouterConfig{CertDir: t.TempDir(), CertErrors: failures{"b.fr": "refusé"}})
	c.expect(t, "POST", "/api/hosts", hostBody("a.fr", 0), 201, "")
	c.expect(t, "POST", "/api/hosts", hostBody("b.fr", 0), 201, "")
	c.expect(t, "POST", "/api/hosts", `{"domains":["c.fr"],"scheme":"http","targetHost":"app","targetPort":80,"tls":"none","enabled":true}`, 201, "")
	want := `[{"domain":"a.fr","hostId":1,"mode":"internal","state":"pending","notAfter":0,"issuer":"","error":""},` +
		`{"domain":"b.fr","hostId":2,"mode":"internal","state":"failed","notAfter":0,"issuer":"","error":"refusé"}]` + "\n"
	if got := c.list(t, "/api/certificates"); got != want {
		t.Fatal(got)
	}
}
