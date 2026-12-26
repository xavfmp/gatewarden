package portal

import "testing"

// TestAccountKey : les écritures d'un même nom partagent leur limite d'essais.
func TestAccountKey(t *testing.T) {
	for _, name := range []string{"carol", "ｃarol", "càrol", "CAROL", " carol "} {
		if got := accountKey(name); got != "carol" {
			t.Errorf("%q : %q", name, got)
		}
	}
	if accountKey("a  b") != "a b" || accountKey("李") == accountKey("王") {
		t.Error("noms confondus ou séparés à tort")
	}
}
