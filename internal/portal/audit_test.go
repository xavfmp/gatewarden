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

// TestAccountLimitShared : toutes les écritures d'un nom comptent ensemble à la connexion, et
// une réussite efface le compte quelle que soit l'écriture.
func TestAccountLimitShared(t *testing.T) {
	b, d := withDirectory(t)
	d.list["càrol"] = d.list["carol"]
	w := b.browser()
	w.ip = "172.18.0.1" // sans limite par adresse
	for range 25 {
		b.status(w.login("càrol", password), 200)
	}
	names := []string{"carol", "càrol", "car\u200bol", "ｃarol"}
	for i := range 20 {
		b.status(w.login(names[i%len(names)], "faux"), 401)
	}
	b.status(w.login("carol", password), 429)
}
