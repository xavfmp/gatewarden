package portal

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// device est un appareil simulé et sa passkey.
type device struct {
	auth virtualwebauthn.Authenticator
	key  virtualwebauthn.Credential
	rp   virtualwebauthn.RelyingParty
}

// newDevice crée un appareil sans passkey enregistrée.
func newDevice() *device {
	return &device{virtualwebauthn.NewAuthenticator(), virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
		virtualwebauthn.RelyingParty{ID: portalName, Name: portalName, Origin: "https://" + portalName}}
}

// create répond au défi options par une nouvelle passkey et renvoie le corps de
// l'enregistrement. extra est ajouté au JSON.
func (d *device) create(t *testing.T, options, extra string) string {
	t.Helper()
	o, err := virtualwebauthn.ParseAttestationOptions(options)
	if err != nil {
		t.Fatal(err, options)
	}
	var user struct {
		PublicKey struct{ User struct{ ID string } }
	}
	json.Unmarshal([]byte(options), &user)
	d.auth.Options.UserHandle = decode64(user.PublicKey.User.ID)
	d.auth.AddCredential(d.key)
	return `{"credential":` + virtualwebauthn.CreateAttestationResponse(d.rp, d.auth, d.key, *o) + extra + `}`
}

// sign répond au défi options avec la passkey et renvoie le corps de la connexion.
func (d *device) sign(t *testing.T, options string) string {
	t.Helper()
	o, err := virtualwebauthn.ParseAssertionOptions(options)
	if err != nil {
		t.Fatal(err, options)
	}
	return `{"credential":` + virtualwebauthn.CreateAssertionResponse(d.rp, d.auth, d.key, *o) + `}`
}

// enroll ajoute au compte connecté dans w une passkey de d, nommée name.
func (w *browser) enroll(d *device, name string) {
	w.b.t.Helper()
	options := w.b.status(w.post("/api/passkeys/register/begin", `{}`), 200)
	w.b.status(w.post("/api/passkeys/register/finish", d.create(w.b.t, options, `,"name":"`+name+`"`)), 200)
}

// loginWith se connecte avec la passkey de d.
func (w *browser) loginWith(d *device) *http.Response {
	w.b.t.Helper()
	return w.post("/api/passkeys/login/finish", d.sign(w.b.t, w.b.status(w.post("/api/passkeys/login/begin", `{}`), 200)))
}

// decode64 décode du base64url.
func decode64(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	return b
}

// TestPasskey : création depuis le compte, puis connexion sans saisir de nom, qui
// ouvre un site exigeant une passkey.
func TestPasskey(t *testing.T) {
	b := newBench(t)
	b.host("a.fr", func(h *host.Host) { h.AccessPasskey = true })
	w, d := b.browser(), newDevice()
	b.status(w.login("alice", password), 200)
	if resp := w.follow(w.page("a.fr", "/")); resp.StatusCode == 200 && w.jar["a.fr"][SiteCookie] != "" {
		t.Fatal("mot de passe accepté sur un site qui exige une passkey")
	}
	options := b.status(w.post("/api/passkeys/register/begin", `{}`), 200)
	for _, want := range []string{`"residentKey":"required"`, `"userVerification":"required"`, `"id":"` + portalName + `"`} {
		if !strings.Contains(options, want) {
			t.Errorf("%s absent de %s", want, options)
		}
	}
	b.status(w.post("/api/passkeys/register/finish", d.create(t, options, `,"name":" Mon téléphone "`)), 200)
	if k := w.account().Passkeys; len(k) != 1 || k[0].Name != "Mon téléphone" {
		t.Fatal(k)
	}
	fresh := b.browser()
	b.status(fresh.loginWith(d), 200)
	if a := fresh.account(); a.Name != "alice" || !a.PasskeySession || a.Passkeys[0].LastUsed != b.now.Unix() {
		t.Fatal(a)
	}
	b.status(fresh.follow(fresh.page("a.fr", "/")), 200)
}

// TestPasskeyInvite : une invitation crée la passkey d'un membre sans mot de passe.
func TestPasskeyInvite(t *testing.T) {
	b := newBench(t)
	bob := store.Member{Name: "bob", Enabled: true}
	bob.Normalize()
	b.write(func(tx *sql.Tx) error { return store.CreateMember(tx, &bob) })
	token := `"token":"` + b.invite(bob.ID) + `"`
	w, d := b.browser(), newDevice()
	b.refused(w.post("/api/passkeys/register/begin", `{}`), 401, "unauthorized")
	b.refused(w.post("/api/passkeys/register/begin", `{"token":"faux"}`), 404, "invite_invalid")
	options := b.status(w.post("/api/passkeys/register/begin", `{`+token+`}`), 200)
	body := d.create(t, options, `,"name":"Clé",`+token)
	b.status(w.post("/api/passkeys/register/finish", body), 200)
	if a := w.account(); a.Name != "bob" || !a.PasskeySession || a.HasPassword {
		t.Fatal(a)
	}
	b.refused(w.post("/api/passkeys/register/begin", `{`+token+`}`), 404, "invite_invalid")
	b.status(b.browser().loginWith(d), 200)
	b.refused(w.send(RolePortal, "DELETE", portalName, "/api/passkeys/1", "", "Origin", "https://"+portalName), 409, "last_means")
}

// TestPasskeyRefused : ce qui ne prouve pas la présence du membre, ici et
// maintenant, est refusé.
func TestPasskeyRefused(t *testing.T) {
	b := newBench(t)
	w, d := b.browser(), newDevice()
	b.status(w.login("alice", password), 200)
	w.enroll(d, "Appareil")
	begin := func(w *browser) string { return b.status(w.post("/api/passkeys/login/begin", `{}`), 200) }
	finish := func(w *browser, body, code string) { b.t.Helper(); b.refusedPasskey(w, body, code) }

	v := b.browser()
	foreign := *d
	foreign.rp.Origin = "https://auth.evil.fr"
	finish(v, foreign.sign(t, begin(v)), "passkey_refused")
	unverified := *d
	unverified.auth.Options.UserNotVerified = true
	finish(v, unverified.sign(t, begin(v)), "passkey_refused")
	unknown := newDevice()
	unknown.auth.Options.UserHandle = d.auth.Options.UserHandle
	finish(v, unknown.sign(t, begin(v)), "passkey_refused")

	body := d.sign(t, begin(v)) // défi d'un autre navigateur
	finish(b.browser(), body, "challenge_expired")
	other := b.browser()
	begin(other)
	finish(other, body, "passkey_refused")

	cookie := v.jar[portalName][PasskeyCookie]
	b.status(v.post("/api/passkeys/login/finish", body), 200)
	v.jar[portalName][PasskeyCookie] = cookie // rejoué
	finish(v, body, "challenge_expired")

	late := b.browser()
	body = d.sign(t, begin(late))
	b.now = b.now.Add(5*time.Minute + time.Second)
	finish(late, body, "challenge_expired")

	// Un défi de connexion ne vaut pas pour un enregistrement.
	b.status(w.loginWith(d), 200)
	options := b.status(w.post("/api/passkeys/register/begin", `{}`), 200)
	second := newDevice()
	body = second.create(t, options, `,"name":"x"`)
	begin(w)
	b.refused(w.post("/api/passkeys/register/finish", body), 401, "challenge_expired")

	disabled := b.browser()
	body = d.sign(t, begin(disabled))
	b.write(func(tx *sql.Tx) error { _, err := tx.Exec("UPDATE members SET enabled=0"); return err })
	finish(disabled, body, "passkey_refused")
	b.write(func(tx *sql.Tx) error { _, err := tx.Exec("UPDATE members SET enabled=1"); return err })
	body = d.sign(t, begin(disabled))
	b.write(func(tx *sql.Tx) error { return store.DeletePasskey(tx, 1, 1, 0) })
	finish(disabled, body, "passkey_refused")
}

// refusedPasskey vérifie que body ne connecte personne.
func (b *bench) refusedPasskey(w *browser, body, code string) {
	b.t.Helper()
	before := w.jar[portalName][PortalCookie]
	b.refused(w.post("/api/passkeys/login/finish", body), http.StatusUnauthorized, code)
	if w.jar[portalName][PortalCookie] != before {
		b.t.Fatal("session ouverte")
	}
}

// TestPasskeyPortalMoved : une passkey ne vaut que pour l'adresse du portail où
// elle a été créée.
func TestPasskeyPortalMoved(t *testing.T) {
	b := newBench(t)
	w, d := b.browser(), newDevice()
	b.status(w.login("alice", password), 200)
	w.enroll(d, "Appareil")
	b.write(func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE member_passkeys SET rp_id='ancien.a.fr'")
		return err
	})
	b.refused(b.browser().loginWith(d), 401, "passkey_refused")
}

// TestPasskeyThrottledPassword : un attaquant qui épuise les essais de mot de passe
// d'un membre ne lui ferme pas la porte.
func TestPasskeyThrottledPassword(t *testing.T) {
	b := newBench(t)
	w, d := b.browser(), newDevice()
	b.status(w.login("alice", password), 200)
	w.enroll(d, "Appareil")
	attacker := b.browser()
	for i := range 21 {
		attacker.ip = "198.51.100." + string(rune('0'+i%10)) + string(rune('0'+i/10%10))
		attacker.login("alice", "faux")
	}
	b.refused(b.browser().login("alice", password), 429, "throttled")
	b.status(b.browser().loginWith(d), 200)
}

// TestPasskeyManage : dix au plus, renommées et retirées par leur membre seul ; un
// mot de passe volé ne permet pas d'en ajouter une à qui en a déjà.
func TestPasskeyManage(t *testing.T) {
	b := newBench(t)
	b.member("bob")
	w := b.browser()
	b.status(w.login("alice", password), 200)
	first := newDevice()
	w.enroll(first, "Appareil")
	b.refused(w.post("/api/passkeys/register/begin", `{}`), 403, "needs_passkey")
	b.refused(w.post("/api/account/password", `{"password":"un nouveau secret"}`), 403, "needs_passkey")
	b.status(w.loginWith(first), 200)
	for range 9 {
		w.enroll(newDevice(), "Autre")
	}
	b.refused(w.post("/api/passkeys/register/begin", `{}`), 409, "too_many_passkeys")

	do := func(w *browser, method, path, body string) *http.Response {
		return w.send(RolePortal, method, portalName, path, body, "Origin", "https://"+portalName)
	}
	b.status(do(w, "PATCH", "/api/passkeys/1", `{"name":"Clé bleue"}`), 200)
	b.refused(do(w, "PATCH", "/api/passkeys/1", `{"name":"  "}`), 422, "invalid_passkey_name")
	if k := w.account().Passkeys; k[0].Name != "Clé bleue" {
		t.Fatal(k)
	}
	bob := b.browser()
	b.status(bob.login("bob", password), 200)
	b.refused(do(bob, "DELETE", "/api/passkeys/1", ""), 404, "not_found")
	b.refused(do(bob, "PATCH", "/api/passkeys/1", `{"name":"x"}`), 404, "not_found")
	b.status(do(w, "DELETE", "/api/passkeys/1", ""), 200)
	b.refused(b.browser().loginWith(first), 401, "passkey_refused")
	b.now = b.now.Add(11 * time.Minute)
	b.refused(do(w, "DELETE", "/api/passkeys/2", ""), 403, "needs_recent")
}

// TestPasskeyCounter : un compteur qui recule, signe d'une copie, est journalisé
// sans bloquer.
func TestPasskeyCounter(t *testing.T) {
	b := newBench(t)
	w, d := b.browser(), newDevice()
	b.status(w.login("alice", password), 200)
	w.enroll(d, "Appareil")
	d.key.Counter = 9
	b.status(b.browser().loginWith(d), 200)
	d.key.Counter = 3
	b.status(b.browser().loginWith(d), 200)
	var n int
	b.write(func(tx *sql.Tx) error {
		return tx.QueryRow("SELECT count(*) FROM audit WHERE action='member.passkey_counter'").Scan(&n)
	})
	if n != 1 {
		t.Fatal(n)
	}
}
