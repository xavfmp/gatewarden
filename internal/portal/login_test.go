package portal

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"gatewarden/internal/store"
)

// TestLogin : la session donne l'identité, et chaque connexion a son jeton.
func TestLogin(t *testing.T) {
	b := newBench(t)
	w := b.browser()
	b.status(w.send(RolePortal, "GET", portalName, "/api/me", ""), 401)
	b.status(w.login("  ALICE ", password), 200)
	first := w.jar[portalName][PortalCookie]
	if body := b.status(w.send(RolePortal, "GET", portalName, "/api/me", ""), 200); !strings.Contains(body, `"name":"alice"`) {
		t.Fatal(body)
	}
	b.status(w.login("alice", password), 200)
	second := w.jar[portalName][PortalCookie]
	if first == second {
		t.Fatal("jeton réutilisé")
	}
	w.jar[portalName][PortalCookie] = first // l'ancienne session est fermée
	b.status(w.send(RolePortal, "GET", portalName, "/api/me", ""), 401)
	w.jar[portalName][PortalCookie] = second
	b.status(w.send(RolePortal, "POST", portalName, "/api/logout", "", "Origin", "https://"+portalName), 200)
	w.jar[portalName] = map[string]string{PortalCookie: second}
	b.status(w.send(RolePortal, "GET", portalName, "/api/me", ""), 401)
}

// TestLoginRefused : la réponse ne dit pas si le nom existe.
func TestLoginRefused(t *testing.T) {
	b := newBench(t)
	off := b.member("off")
	off.Enabled = false
	noPassword := store.Member{Name: "sans", Enabled: true}
	noPassword.Normalize()
	b.write(func(tx *sql.Tx) error {
		if err := store.UpdateMember(tx, &off); err != nil {
			return err
		}
		return store.CreateMember(tx, &noPassword)
	})
	replies := map[string]bool{}
	for i, name := range []string{"alice", "inconnu", "off", "sans", "pas un nom", ""} {
		w := b.browser()
		w.ip = fmt.Sprintf("203.0.113.%d", i)
		secret := password
		if name == "alice" {
			secret = "faux mot de passe"
		}
		replies[b.status(w.login(name, secret), 401)] = true
	}
	w := b.browser()
	w.ip = "203.0.113.99"
	replies[b.status(w.login("sans", ""), 401)] = true
	if len(replies) != 1 {
		t.Fatal(replies)
	}
}

// TestLoginOrigin : une autre page ne peut pas connecter ou déconnecter le
// visiteur.
func TestLoginOrigin(t *testing.T) {
	b := newBench(t)
	w := b.browser()
	body := `{"name":"alice","password":"` + password + `"}`
	for _, origin := range []string{"", "null", "https://a.fr", "http://" + portalName, "https://" + portalName + ".evil.fr"} {
		b.status(w.send(RolePortal, "POST", portalName, "/api/login", body, "Origin", origin), 403)
	}
	b.status(w.login("alice", password), 200)
	b.status(w.send(RolePortal, "POST", portalName, "/api/logout", "", "Origin", "https://a.fr"), 403)
	b.status(w.send(RolePortal, "GET", portalName, "/api/me", ""), 200)
}

// TestLoginLimits : cinq essais par adresse et par quart d'heure, vingt par compte
// et par heure, d'où qu'ils viennent.
func TestLoginLimits(t *testing.T) {
	b := newBench(t)
	w := b.browser()
	for range 5 {
		b.status(w.login("x", "faux"), 401)
	}
	b.status(w.login("alice", password), 429)
	b.now = b.now.Add(16 * time.Minute)
	b.status(w.login("alice", password), 200)

	for i := range 20 {
		w := b.browser()
		w.ip = fmt.Sprintf("198.51.100.%d", i)
		b.status(w.login("alice", "faux"), 401)
	}
	w = b.browser()
	w.ip = "198.51.100.200"
	b.status(w.login("alice", password), 429)
	// Un autre compte n'est pas gêné, et le même délai vaut pour un nom inconnu.
	b.member("bob")
	b.status(w.login("bob", password), 200)
	b.now = b.now.Add(61 * time.Minute)
	b.status(w.login("alice", password), 200)
}

// TestLoginSharedAddress : selon le réseau Docker, tous les visiteurs portent
// l'adresse de la passerelle ; un inconnu ne doit pas les bloquer tous. La limite par
// compte reste.
func TestLoginSharedAddress(t *testing.T) {
	b := newBench(t)
	for _, ip := range []string{"172.18.0.1", "fd00::1", "127.0.0.1"} {
		w := b.browser()
		w.ip = ip
		for range 6 {
			b.status(w.login("inconnu-"+strings.ReplaceAll(ip, ":", "-"), "faux"), 401)
		}
		b.status(w.login("alice", password), 200)
	}
	w := b.browser()
	w.ip = "172.18.0.1"
	for range 20 {
		w.login("alice", "faux")
	}
	b.status(w.login("alice", password), 429)
}

// TestLoginIPv6 : un réseau /64 compte pour une seule adresse.
func TestLoginIPv6(t *testing.T) {
	b := newBench(t)
	w := b.browser()
	for i := range 5 {
		w.ip = fmt.Sprintf("2001:db8::%d", i)
		b.status(w.login("x", "faux"), 401)
	}
	w.ip = "2001:db8::ffff"
	b.status(w.login("x", "faux"), 429)
	w.ip = "2001:db8:0:1::1"
	b.status(w.login("x", "faux"), 401)
}

// TestLoginBusy : au-delà de la file d'attente, le portail le dit au lieu de
// s'épuiser.
func TestLoginBusy(t *testing.T) {
	b := newBench(t)
	release := b.p.passwords.Fill()
	b.status(b.browser().login("alice", password), 503)
	release()
	b.status(b.browser().login("alice", password), 200)
}
