package host

import "testing"

// TestDiff : seuls les champs modifiés, avec l'ancienne et la nouvelle valeur.
func TestDiff(t *testing.T) {
	old := Host{ID: 1, Domains: []string{"a.fr"}, Scheme: "http", TargetHost: "app", TargetPort: 80, TLS: TLSACME, Enabled: true, Version: 1}
	new := old
	new.TargetPort, new.Enabled, new.Version = 8080, false, 2
	new.Domains = []string{"a.fr", "b.fr"}
	want := "domains: a.fr → a.fr, b.fr; targetPort: 80 → 8080; enabled: true → false"
	if got := Diff(old, new); got != want {
		t.Fatalf("%q", got)
	}
	redirect := old
	redirect.Kind, redirect.RedirectURL, redirect.RedirectCode, redirect.KeepPath = KindRedirect, "https://b.fr", 301, true
	old.Kind = KindProxy
	if got := Diff(old, redirect); got != "kind: proxy → redirect; redirectUrl:  → https://b.fr; redirectCode: 0 → 301; keepPath: false → true" {
		t.Fatalf("%q", got)
	}
	id := int64(7)
	custom := old
	custom.CertificateID = &id
	if got := Diff(old, custom); got != "certificateId: - → 7" {
		t.Fatalf("%q", got)
	}
	if got := Diff(old, old); got != "" {
		t.Fatalf("%q", got)
	}
}
