package geoip

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

// sample suit la forme du fichier de DB-IP : bornes comprises, « ZZ » si inconnu.
const sample = `0.0.0.0,0.255.255.255,ZZ
1.0.0.0,1.0.0.255,AU
1.0.1.0,1.0.3.255,CN
1.0.4.0,1.0.4.255,CN
2.0.0.0,2.0.0.0,FR
255.255.255.255,255.255.255.255,DE
2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP
2001:db8::,2001:db8::ff,FR
2001:db8::100,2001:db8:0:1:ffff:ffff:ffff:ffff,DE
`

// open construit une base depuis csv et la relit.
func open(t *testing.T, csv string) *DB {
	t.Helper()
	var out bytes.Buffer
	if err := Build("2026-12", strings.NewReader(csv), &out); err != nil {
		t.Fatal(err)
	}
	db, err := Read(&out)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// TestCountry : bornes, trous, réseaux et adresses sans pays.
func TestCountry(t *testing.T) {
	db := open(t, sample)
	for ip, want := range map[string]string{
		"0.0.0.1": "", "0.255.255.255": "", "1.0.0.0": "AU", "1.0.0.255": "AU", "1.0.1.0": "CN", "1.0.4.255": "CN", "1.0.5.0": "",
		"1.255.255.255": "", "2.0.0.0": "FR", "2.0.0.1": "", "255.255.255.255": "DE", "::ffff:1.0.0.7": "AU", "1.0.0.0/24": "AU",
		"2001:200::": "JP", "2001:200:ffff::1": "JP", "2001:201::": "", "2001:db8::1": "FR", "2001:db8:0:1::1": "DE", "2001:db8:0:2::": "", "::1": "", "ffff::": "",
		"2001:200::1%eth0": "JP", "": "", "x": "",
	} {
		if got := db.Country(ip); got != want {
			t.Errorf("%q : %q, attendu %q", ip, got, want)
		}
	}
	if db.Month != "2026-12" {
		t.Error(db.Month)
	}
	if got := db.Codes(); !slices.Equal(got, []string{"AU", "CN", "DE", "FR", "JP"}) {
		t.Error(got)
	}
}

// TestBuildRefuses : un fichier abîmé ou d'une autre forme n'est pas accepté en silence.
func TestBuildRefuses(t *testing.T) {
	for name, csv := range map[string]string{
		"vide": "", "adresse": "x,1.0.0.0,FR\n", "pays": "1.0.0.0,1.0.0.1,France\n", "à l'envers": "1.0.0.1,1.0.0.0,FR\n", "colonnes": "1.0.0.0,FR\n",
		"mélange": "1.0.0.0,2001::,FR\n", "désordre": "2.0.0.0,2.0.0.1,FR\n1.0.0.0,1.0.0.1,FR\n", "recouvrement": "1.0.0.0,1.0.0.9,FR\n1.0.0.9,1.0.0.10,DE\n",
	} {
		if err := Build("2026-12", strings.NewReader(csv), &bytes.Buffer{}); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
	if err := Build("décembre", strings.NewReader(sample), &bytes.Buffer{}); err == nil {
		t.Error("mois accepté")
	}
	if _, err := Read(strings.NewReader("abîmé")); err == nil {
		t.Error("base abîmée acceptée")
	}
}

// TestEmbedded : la base livrée est entière, et juste pour des adresses qui ne
// changent pas de pays. Elle échoue si l'on a oublié « sh scripts/countries.sh ».
func TestEmbedded(t *testing.T) {
	for ip, want := range map[string]string{"8.8.8.8": "US", "193.0.6.139": "NL", "2001:67c:2e8:22::c100:68b": "NL", "192.168.1.2": "", "10.0.0.1": "", "fd00::1": "", "127.0.0.1": ""} {
		if got := Country(ip); got != want {
			t.Errorf("%s : %q, attendu %q", ip, got, want)
		}
	}
	if db := shipped(); !complete(db) || db.Month < "2026-12" {
		t.Errorf("base incomplète : %d réseaux IPv4, %d IPv6, %d pays", len(db.v4.starts), len(db.v6.starts), len(Codes()))
	}
}

func BenchmarkCountry(b *testing.B) {
	Country("8.8.8.8")
	for b.Loop() {
		Country("193.0.6.139")
	}
}
