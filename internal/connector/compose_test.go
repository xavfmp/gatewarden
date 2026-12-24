package connector

import (
	"strings"
	"testing"
)

// TestComposeName : même un nom qui aurait échappé à la vérification (restauration) ne
// sort pas du commentaire.
func TestComposeName(t *testing.T) {
	out := Compose(Connector{Name: "a\u2028include: [x]\nservices:\u0085b"}, Token{Endpoint: "a.fr:1", Address: GatewayAddress}, "img", "fr")
	if first, _, _ := strings.Cut(out, "\n"); !strings.Contains(first, "include: [x] services: b") || strings.ContainsAny(out, "\u2028\u0085") {
		t.Fatal(out)
	}
}
