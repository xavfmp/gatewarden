package e2e

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
	"time"
)

// Compte jetable qui a la double authentification : celui du banc n'en a pas, les autres
// essais s'y connectent.
const (
	secondEmail    = "deux@exemple.test"
	secondPassword = "mot de passe du second compte"
	// secondFile garde la clé, puis les codes de secours, un par ligne, entre deux passages.
	secondFile = "/scratch/second-facteur"
)

// totp calcule un code à la place du téléphone, sans rien emprunter à Gatewarden.
func totp(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha1.New, key)
	binary.Write(mac, binary.BigEndian, at.Unix()/30)
	sum := mac.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[sum[19]&15:])&0x7fffffff%1_000_000)
}

// enter donne le mot de passe du second compte et renvoie sa session, ouverte seulement s'il
// n'a pas la double authentification, et la réponse.
func enter(t *testing.T) (*session, map[string]any) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	s := &session{http: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
	code, out := s.call(t, "POST", "/api/login", map[string]string{"email": secondEmail, "password": secondPassword})
	if code != 200 {
		t.Fatal(code, out)
	}
	s.csrf, _ = out["csrf"].(string)
	return s, out
}

// enterWith passe les deux étapes et renvoie le code HTTP de la seconde.
func enterWith(t *testing.T, code string) (*session, int) {
	t.Helper()
	s, out := enter(t)
	if out["next"] != "code" || s.csrf != "" {
		t.Fatal("pas de code demandé :", out)
	}
	if status, out := s.call(t, "GET", "/api/me", nil); status != 401 {
		t.Fatal("session ouverte avant le code :", out)
	}
	status, out := s.call(t, "POST", "/api/login/code", map[string]any{"ticket": out["ticket"], "code": code})
	s.csrf, _ = out["csrf"].(string)
	return s, status
}

// TestSecondFactor : activation, puis connexion par un code du téléphone et par un code de
// secours.
func TestSecondFactor(t *testing.T) {
	phase(t, "second-factor")
	owner := login(t)
	if code, out := owner.call(t, "POST", "/api/users", map[string]string{"email": secondEmail, "password": secondPassword, "current": password}); code != 201 {
		t.Fatal(code, out)
	}
	s, _ := enter(t)
	code, key := s.call(t, "POST", "/api/me/second-factor", map[string]string{"password": secondPassword})
	if code != 200 {
		t.Fatal(code, key)
	}
	secret := key["secret"].(string)
	now := time.Now()
	code, out := s.call(t, "POST", "/api/me/second-factor/enable", map[string]string{"code": totp(t, secret, now)})
	if code != 200 {
		t.Fatal(code, out)
	}
	lines := []string{secret}
	for _, c := range out["codes"].([]any) {
		lines = append(lines, c.(string))
	}
	if err := os.WriteFile(secondFile, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, status := enterWith(t, totp(t, secret, now)); status != 401 {
		t.Fatal("code de l'activation accepté une seconde fois :", status)
	}
	// Le code suivant est admis avec 30 secondes d'avance : inutile de l'attendre.
	if _, status := enterWith(t, totp(t, secret, now.Add(30*time.Second))); status != 200 {
		t.Fatal(status)
	}
	if _, status := enterWith(t, lines[1]); status != 200 {
		t.Fatal(status)
	}
}

// TestSecondFactorKept : une sauvegarde faite depuis l'activation la ramène, avec ses codes
// de secours et ceux qui ont déjà servi.
func TestSecondFactorKept(t *testing.T) {
	phase(t, "second-factor-kept")
	file, err := os.ReadFile(secondFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(string(file))
	if _, status := enterWith(t, lines[1]); status != 401 {
		t.Fatal("code de secours déjà employé :", status)
	}
	s, status := enterWith(t, lines[2])
	if status != 200 {
		t.Fatal(status)
	}
	if _, me := s.call(t, "GET", "/api/me", nil); me["recoveryCodes"] != 8.0 {
		t.Fatal(me)
	}
	// L'activation a employé le code de la période suivante, et la restauration s'en souvient.
	info, err := os.Stat(secondFile)
	if err != nil {
		t.Fatal(err)
	}
	for time.Now().Unix()/30 <= info.ModTime().Unix()/30 {
		time.Sleep(500 * time.Millisecond)
	}
	if _, status := enterWith(t, totp(t, lines[0], time.Now().Add(30*time.Second))); status != 200 {
		t.Fatal("code du téléphone :", status)
	}
}

// TestSecondFactorOff : après « gatewarden disable-2fa », le mot de passe suffit.
func TestSecondFactorOff(t *testing.T) {
	phase(t, "second-factor-off")
	s, out := enter(t)
	if s.csrf == "" || out["secondFactor"] != false {
		t.Fatal(out)
	}
}
