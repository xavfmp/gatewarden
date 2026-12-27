package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gatewarden/internal/auth"
	"gatewarden/internal/autobackup"
	"gatewarden/internal/store"
)

const adminPassword = "un mot de passe long"

// phone joue l'application du téléphone : la clé, et l'horloge du test.
type phone struct {
	secret string
	now    *time.Time
}

// code cherche le code de l'instant : le seul de six chiffres que CheckCode accepte. Il
// avance l'horloge d'une période, pour que chaque code soit neuf.
func (p phone) code(t *testing.T) string {
	t.Helper()
	*p.now = p.now.Add(30 * time.Second)
	return auth.CodeAt(p.secret, *p.now)
}

// enroll active la double authentification du client c et renvoie son téléphone et ses
// codes de secours.
func enroll(t *testing.T, c *client, password string, now *time.Time) (phone, []string) {
	t.Helper()
	out := c.expect(t, "POST", "/api/me/second-factor", `{"password":"`+password+`"}`, 200, "")
	p := phone{out["secret"].(string), now}
	if !strings.Contains(out["uri"].(string), p.secret) {
		t.Fatal(out)
	}
	out = c.expect(t, "POST", "/api/me/second-factor/enable", `{"code":"`+p.code(t)+`"}`, 200, "")
	codes := []string{}
	for _, v := range out["codes"].([]any) {
		codes = append(codes, v.(string))
	}
	return p, codes
}

// firstStep donne le mot de passe et renvoie le ticket.
func firstStep(t *testing.T, c *client, body string) string {
	t.Helper()
	out := c.expect(t, "POST", "/api/login", body, 200, "")
	if out["next"] != "code" || len(out) != 2 || c.cookie != nil {
		t.Fatal(out, c.cookie)
	}
	return out["ticket"].(string)
}

// second est le corps de la seconde étape.
func second(ticket, code string) string { return `{"ticket":"` + ticket + `","code":"` + code + `"}` }

// TestLoginCode : pas de session avant le code ; le ticket sert une fois, cinq minutes, et
// tombe avec le mot de passe.
func TestLoginCode(t *testing.T) {
	c, _, _, now := signedIn(t)
	other := &client{h: c.h, remote: c.remote}
	other.expect(t, "POST", "/api/login", loginBody, 200, "")
	p, codes := enroll(t, c, adminPassword, now)
	if len(codes) != 10 {
		t.Fatal(codes)
	}
	other.expect(t, "GET", "/api/me", "", 401, "unauthorized") // ouverte avec le mot de passe seul
	if me := c.expect(t, "GET", "/api/me", "", 200, ""); me["secondFactor"] != true || me["recoveryCodes"] != 10.0 {
		t.Fatal(me)
	}

	v := &client{h: c.h, remote: c.remote}
	v.expect(t, "POST", "/api/login", `{"email":"admin@exemple.fr","password":"faux mot de passe"}`, 401, "invalid_credentials")
	ticket := firstStep(t, v, loginBody)
	if out := v.expect(t, "POST", "/api/login/code", second(ticket, "000000"), 401, "bad_code"); out["now"] != float64(now.Unix()) {
		t.Fatal(out)
	}
	good := p.code(t)
	v.expect(t, "POST", "/api/login/code", second(ticket, good), 200, "")
	v.expect(t, "GET", "/api/me", "", 200, "")
	w := &client{h: c.h, remote: c.remote}
	w.expect(t, "POST", "/api/login/code", second(ticket, p.code(t)), 401, "login_expired")

	// Le même code ne sert pas deux fois, même avec un ticket neuf.
	ticket = firstStep(t, w, loginBody)
	last := p.code(t)
	w.expect(t, "POST", "/api/login/code", second(ticket, last), 200, "")
	w = &client{h: c.h, remote: c.remote}
	ticket = firstStep(t, w, loginBody)
	w.expect(t, "POST", "/api/login/code", second(ticket, last), 401, "used_code")

	// Code de secours : une fois, et le nombre restant est au journal.
	w.expect(t, "POST", "/api/login/code", second(ticket, strings.ToUpper(codes[3])), 200, "")
	w = &client{h: c.h, remote: c.remote}
	ticket = firstStep(t, w, loginBody)
	w.expect(t, "POST", "/api/login/code", second(ticket, codes[3]), 401, "bad_code")
	audit := c.list(t, "/api/audit")
	if !strings.Contains(audit, `"detail":"left: 9"`) || strings.Contains(audit, codes[3]) || strings.Contains(audit, p.secret) {
		t.Fatal(audit)
	}

	*now = now.Add(5 * time.Minute)
	w.expect(t, "POST", "/api/login/code", second(ticket, p.code(t)), 401, "login_expired")
	ticket = firstStep(t, w, loginBody)
	c.expect(t, "POST", "/api/me/password", `{"current":"`+adminPassword+`","new":"`+newPassword+`","code":"`+p.code(t)+`"}`, 200, "")
	w.expect(t, "POST", "/api/login/code", second(ticket, p.code(t)), 401, "login_expired")
	w.expect(t, "POST", "/api/login/code", second("", "123456"), 401, "login_expired")
}

// TestLoginCodeTogether : le même code envoyé deux fois en même temps n'ouvre qu'une
// session, avec un ticket ou deux ; un ticket n'en ouvre pas deux avec deux codes.
func TestLoginCodeTogether(t *testing.T) {
	c, _, _, now := signedIn(t)
	p, codes := enroll(t, c, adminPassword, now)
	login := func() string { return firstStep(t, &client{h: c.h, remote: c.remote}, loginBody) }
	a, b := login(), login()
	good := p.code(t)
	for name, bodies := range map[string][]string{
		"deux tickets, un code": {second(a, good), second(b, good)},
		"un ticket, deux codes": {second(login(), codes[0]), ""},
	} {
		if bodies[1] == "" {
			bodies[1] = strings.Replace(bodies[0], codes[0], codes[1], 1)
		}
		status := make([]int, len(bodies))
		var wg sync.WaitGroup
		for i, body := range bodies {
			wg.Go(func() {
				status[i], _ = (&client{h: c.h, remote: c.remote}).do(t, "POST", "/api/login/code", body)
			})
		}
		wg.Wait()
		if slices.Sort(status); status[0] != 200 || status[1] != 401 {
			t.Errorf("%s : %v", name, status)
		}
	}
}

// TestLoginCodeWithdrawn : double authentification retirée, ou compte supprimé, entre les
// deux étapes.
func TestLoginCodeWithdrawn(t *testing.T) {
	c, _, s, now := signedIn(t)
	b := bob(t, c)
	p, _ := enroll(t, b, "le secret de bob !", now)
	v := &client{h: c.h, remote: c.remote}
	body := `{"email":"bob@exemple.fr","password":"le secret de bob !"}`
	ticket := firstStep(t, v, body)
	c.expect(t, "POST", "/api/users/2/second-factor/disable", `{"password":"`+adminPassword+`"}`, 200, "")
	v.expect(t, "POST", "/api/login/code", second(ticket, p.code(t)), 401, "login_expired")
	b.expect(t, "GET", "/api/me", "", 401, "unauthorized")
	c.expect(t, "POST", "/api/users/2/second-factor/disable", `{"password":"`+adminPassword+`"}`, 404, "not_found")
	b = &client{h: c.h, remote: c.remote}
	b.expect(t, "POST", "/api/login", body, 200, "")
	p, _ = enroll(t, b, "le secret de bob !", now)
	ticket = firstStep(t, v, body)
	if err := s.store.Tx(t.Context(), func(tx *sql.Tx) error { _, err := store.DeleteUser(tx, 2, "admin@exemple.fr"); return err }); err != nil {
		t.Fatal(err)
	}
	v.expect(t, "POST", "/api/login/code", second(ticket, p.code(t)), 401, "login_expired")
}

// TestCodeThrottle : cinq codes faux bloquent ce compte, d'où qu'ils viennent et même en
// repassant par le mot de passe ; ni les autres comptes, ni les sessions ouvertes.
func TestCodeThrottle(t *testing.T) {
	c, _, _, now := signedIn(t)
	b := bob(t, c)
	bobPhone, _ := enroll(t, b, "le secret de bob !", now)
	p, codes := enroll(t, c, adminPassword, now)
	v := &client{h: c.h}
	for i := range 5 {
		v.remote = "192.168.1." + string(rune('1'+i)) + ":9"
		v.expect(t, "POST", "/api/login/code", second(firstStep(t, v, loginBody), "000000"), 401, "bad_code")
	}
	ticket := firstStep(t, v, loginBody)
	v.expect(t, "POST", "/api/login/code", second(ticket, p.code(t)), 429, "code_throttled")
	v.expect(t, "POST", "/api/login/code", second(ticket, codes[0]), 429, "code_throttled")
	c.expect(t, "GET", "/api/hosts", "", 200, "")
	w := &client{h: c.h, remote: c.remote}
	w.expect(t, "POST", "/api/login/code", second(firstStep(t, w, `{"email":"bob@exemple.fr","password":"le secret de bob !"}`), bobPhone.code(t)), 200, "")
	*now = now.Add(15 * time.Minute)
	v.expect(t, "POST", "/api/login/code", second(firstStep(t, v, loginBody), p.code(t)), 200, "")
}

// TestEnroll : rien n'est actif sans code valable ; la clé attend un quart d'heure, pour
// cette session seulement, et ne ressort plus ensuite.
func TestEnroll(t *testing.T) {
	c, _, _, now := signedIn(t)
	c.expect(t, "POST", "/api/me/second-factor", `{"password":"faux mot de passe"}`, 401, "invalid_credentials")
	c.expect(t, "POST", "/api/me/second-factor/enable", `{"code":"123456"}`, 409, "enroll_expired")
	out := c.expect(t, "POST", "/api/me/second-factor", `{"password":"`+adminPassword+`"}`, 200, "")
	p := phone{out["secret"].(string), now}
	c.expect(t, "POST", "/api/me/second-factor/enable", `{"code":"000000"}`, 401, "bad_code")
	other := &client{h: c.h, remote: c.remote}
	other.expect(t, "POST", "/api/login", loginBody, 200, "") // toujours sans code
	other.expect(t, "POST", "/api/me/second-factor/enable", `{"code":"`+p.code(t)+`"}`, 409, "enroll_expired")
	*now = now.Add(15 * time.Minute)
	c.expect(t, "POST", "/api/me/second-factor/enable", `{"code":"`+p.code(t)+`"}`, 409, "enroll_expired")
	p, old := enroll(t, c, adminPassword, now)
	c.expect(t, "POST", "/api/me/second-factor", `{"password":"`+adminPassword+`"}`, 409, "second_factor_on")
	all := c.list(t, "/api/me") + c.list(t, "/api/users") + c.list(t, "/api/audit")
	if strings.Contains(all, p.secret) || !strings.Contains(all, "user.2fa.enable") || !strings.Contains(all, `"secondFactor":true`) {
		t.Fatal(all)
	}

	// Nouveaux codes de secours : les anciens ne valent plus rien.
	c.expect(t, "POST", "/api/me/second-factor/codes", `{"password":"`+adminPassword+`","code":"`+p.code(t)+`"}`, 200, "")
	c.expect(t, "POST", "/api/me/second-factor/disable", `{"password":"`+adminPassword+`","code":"`+old[0]+`"}`, 401, "bad_code")
	c.expect(t, "POST", "/api/me/second-factor/disable", `{"password":"`+adminPassword+`","code":"`+p.code(t)+`"}`, 200, "")
	if me := c.expect(t, "GET", "/api/me", "", 200, ""); me["secondFactor"] != false {
		t.Fatal(me)
	}
	c.expect(t, "POST", "/api/me/second-factor/codes", `{"password":"`+adminPassword+`"}`, 409, "second_factor_missing")
}

// TestRequired : exigée de tous, elle ne laisse à qui ne l'a pas que l'activation, son
// identité et la déconnexion, y compris dans une session déjà ouverte.
func TestRequired(t *testing.T) {
	c, _, _, now := signedIn(t)
	b := bob(t, c)
	on := func(code string) string {
		return `{"required":true,"password":"` + adminPassword + `","code":"` + code + `"}`
	}
	c.expect(t, "PUT", "/api/second-factor/required", on(""), 409, "second_factor_missing")
	p, _ := enroll(t, c, adminPassword, now)
	c.expect(t, "PUT", "/api/second-factor/required", on(p.code(t)), 200, "")
	for _, path := range []string{"/api/hosts", "/api/users", "/api/audit", "/api/backup/auto"} {
		b.expect(t, "GET", path, "", 403, "second_factor_required")
	}
	b.expect(t, "POST", "/api/me/password", `{"current":"le secret de bob !","new":"`+newPassword+`"}`, 403, "second_factor_required")
	if me := b.expect(t, "GET", "/api/me", "", 200, ""); me["required"] != true || me["secondFactor"] != false {
		t.Fatal(me)
	}
	b.expect(t, "POST", "/api/logout", "{}", 200, "")
	b = &client{h: c.h, remote: c.remote}
	b.expect(t, "POST", "/api/login", `{"email":"bob@exemple.fr","password":"le secret de bob !"}`, 200, "")
	enroll(t, b, "le secret de bob !", now)
	b.expect(t, "GET", "/api/hosts", "", 200, "")
	c.expect(t, "PUT", "/api/second-factor/required", strings.Replace(on(p.code(t)), "true", "false", 1), 200, "")
	if got := c.list(t, "/api/audit"); strings.Count(got, "user.2fa.required") != 2 {
		t.Fatal(got)
	}
}

// guarded liste les actions sensibles, avec un corps valable sauf la preuve d'identité :
// CREDS y tient la place du mot de passe et du code. free liste les autres routes qui
// modifient quelque chose, avec la raison de s'en passer. Une route nouvelle doit figurer
// dans l'une ou l'autre.
var (
	guarded = map[string]string{
		"POST /api/me/password":                      `{"current":"` + adminPassword + `","new":"` + newPassword + `"CODE}`,
		"POST /api/me/second-factor/codes":           `{CREDS}`,
		"POST /api/me/second-factor/disable":         `{CREDS}`,
		"POST /api/users/{id}/second-factor/disable": `{CREDS}`,
		"PUT /api/second-factor/required":            `{"required":true,CREDS}`,
		"POST /api/users":                            `{"email":"x@y.fr","password":"le secret de x !!","current":"` + adminPassword + `"CODE}`,
		"DELETE /api/users/{id}":                     `{CREDS}`,
		"POST /api/backup":                           `{"passphrase":"une phrase bien longue",CREDS}`,
		"POST /api/restore":                          ``, // formulaire : voir TestRestoreCode
		"PUT /api/backup/auto":                       `{"version":1,"hour":3,"zone":"Europe/Paris","keep":{"days":1},CREDS}`,
		"POST /api/backup/files/download":            ``, // voir TestDownloadCopyCode
		"DELETE /api/logs":                           ``, // voir TestClearLogsCode
		"POST /api/backup/auto/key":                  `{"renew":true,CREDS}`,
	}
	free = []string{
		"POST /api/logout",                                                // ne donne rien
		"POST /api/me/second-factor", "POST /api/me/second-factor/enable", // mot de passe, puis code de la nouvelle clé
		"POST /api/backup/auto/test", "POST /api/backup/auto/run", "POST /api/backup/auto/check", // n'envoient rien ailleurs que là où c'est déjà réglé, ou un fichier vide
		"/api/monitoring", // un jeton qui montre moins que la session : ni réglage, ni requête
		// Gestion courante des sites : une session ouverte suffit, comme avant.
		"/api/hosts", "/api/streams", "/api/connectors", "/api/certificates", "/api/dns", "/api/notfound", "/api/members", "/api/groups", "/api/member",
		"/api/directory", "/api/portal", "/api/alerts", "/api/security", "/api/logs/settings", "/api/countries/update", "/api/caddy", "/api/config",
	}
)

// TestConfirm : chaque action sensible refuse le mot de passe sans le code, puis un code
// faux ; et aucune route n'est oubliée.
func TestConfirm(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	declared := regexp.MustCompile(`HandleFunc\("((?:POST|PUT|PATCH|DELETE) [^"]+)", rt\.require`)
	found := 0
	for _, name := range files {
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range declared.FindAllStringSubmatch(string(source), -1) {
			found++
			_, sensitive := guarded[m[1]]
			_, path, _ := strings.Cut(m[1], " ")
			plain := slices.ContainsFunc(free, func(f string) bool { return f == m[1] || strings.HasPrefix(f, "/") && strings.HasPrefix(path, f) })
			if sensitive == plain {
				t.Errorf("%s : à ranger dans guarded ou dans free", m[1])
			}
		}
	}
	if found < 30 {
		t.Fatalf("%d routes trouvées", found)
	}

	c, _, _, now := signedIn(t)
	b := bob(t, c)
	enroll(t, b, "le secret de bob !", now)
	enroll(t, c, adminPassword, now)
	c.expect(t, "POST", "/api/backup/auto/key", `{}`, 200, "")
	for route, body := range guarded {
		if body == "" {
			continue
		}
		method, path, _ := strings.Cut(route, " ")
		path = strings.Replace(path, "{id}", "2", 1)
		with := func(code string) string {
			extra := `,"code":"` + code + `"`
			return strings.NewReplacer("CREDS", `"password":"`+adminPassword+`"`+extra, "CODE", extra).Replace(body)
		}
		if got, out := c.do(t, method, path, with("")); got != 401 || out["error"] != "code_required" {
			t.Errorf("%s sans code : %d %v", route, got, out)
		}
		if got, out := c.do(t, method, path, with("000000")); got != 401 || out["error"] != "bad_code" {
			t.Errorf("%s, code faux : %d %v", route, got, out)
		}
		if got, out := c.do(t, method, path, strings.ReplaceAll(with("000000"), adminPassword, "faux mot de passe")); got != 401 || out["error"] != "invalid_credentials" {
			t.Errorf("%s, mot de passe faux : %d %v", route, got, out)
		}
		*now = now.Add(15 * time.Minute) // les essais sont comptés
	}
}

// TestLoginLooksTheSame : avant un bon mot de passe, rien ne distingue un compte protégé
// d'un compte inconnu.
func TestLoginLooksTheSame(t *testing.T) {
	c, _, _, now := signedIn(t)
	enroll(t, c, adminPassword, now)
	answer := func(email string) string {
		req := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"email":"`+email+`","password":"faux mot de passe"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "192.168.7.7:1"
		rec := httptest.NewRecorder()
		c.h.ServeHTTP(rec, req)
		return rec.Result().Status + rec.Body.String()
	}
	if a, b := answer("admin@exemple.fr"), answer("inconnu@exemple.fr"); a != b {
		t.Fatal(a, b)
	}
}

// recoverable active la double authentification du client c, à l'heure now, et renvoie ses
// codes de secours, qui ne dépendent pas de l'horloge.
func recoverable(t *testing.T, c *client, now time.Time) []string {
	t.Helper()
	c.expect(t, "GET", "/api/me", "", 200, "") // le jeton CSRF
	_, codes := enroll(t, c, adminPassword, &now)
	return codes
}

// TestRestoreCode : restaurer demande aussi le code, dans le formulaire.
func TestRestoreCode(t *testing.T) {
	c, _, s, now := server(t)
	restarts := 0
	c.h = NewRouter(s, RouterConfig{SetupToken: "jeton", Now: func() time.Time { return *now }, DataDir: t.TempDir(), Restart: func() { restarts++ }})
	c.expect(t, "POST", "/api/setup", setupBody, 201, "")
	c.expect(t, "POST", "/api/login", loginBody, 200, "")
	file := c.post("/api/backup", "application/json", strings.NewReader(backupBody)).Body.Bytes()
	_, codes := enroll(t, c, adminPassword, now)
	try := func(status int, want string, fields ...string) {
		t.Helper()
		kind, body := form(file, append([]string{"password", adminPassword, "passphrase", backupPhrase}, fields...)...)
		if rec := c.post("/api/restore", kind, body); rec.Code != status || !strings.Contains(rec.Body.String(), want) {
			t.Fatal(rec.Code, rec.Body)
		}
	}
	try(401, "code_required")
	try(401, "bad_code", "code", "000000")
	if restarts != 0 {
		t.Fatal("restauré sans code")
	}
	try(202, "", "code", codes[0])
	if restarts != 1 {
		t.Fatal(restarts)
	}
}

// TestDownloadCopyCode : une copie ne se télécharge pas sans le code, et une copie absente
// n'en consomme pas.
func TestDownloadCopyCode(t *testing.T) {
	c, s, _ := autoClient(t)
	a, _ := s.store.AutoBackup(t.Context())
	name := autobackup.Name(a.Installation, time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC))
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("list-type") {
			fmt.Fprintf(w, "<R><Contents><Key>%s</Key><Size>6</Size></Contents></R>", name)
			return
		}
		fmt.Fprint(w, "copie!")
	}))
	defer fake.Close()
	c.expect(t, "PUT", "/api/backup/auto", autoBody(1, `,"passphrase":"une phrase secrète","s3Secret":"x","s3":{"enabled":true,"endpoint":"`+fake.URL+`","bucket":"b","accessKey":"AK"}`), 200, "")
	codes := recoverable(t, c, time.Unix(1_800_000_000, 0)) // l'heure d'autoClient
	ask := func(name, code string) string {
		return fmt.Sprintf(`{"destination":"s3","name":%q,"password":%q,"code":%q}`, name, adminPassword, code)
	}
	const path = "/api/backup/files/download"
	c.expect(t, "POST", path, ask(name, ""), 401, "code_required")
	c.expect(t, "POST", path, ask(name, "000000"), 401, "bad_code")
	c.expect(t, "POST", path, ask("absente", codes[0]), 404, "not_found")
	if rec := c.post(path, "application/json", strings.NewReader(ask(name, codes[0]))); rec.Code != 200 || rec.Body.String() != "copie!" {
		t.Fatal(rec.Code, rec.Body)
	}
}

// TestClearLogsCode : rien n'est effacé sans le code.
func TestClearLogsCode(t *testing.T) {
	c, _, _ := withLogs(t)
	codes := recoverable(t, c, time.Now())
	body := func(code string) string { return `{"password":"` + adminPassword + `","code":"` + code + `"}` }
	c.expect(t, "DELETE", "/api/logs", body(""), 401, "code_required")
	c.expect(t, "DELETE", "/api/logs", body("000000"), 401, "bad_code")
	if len(c.expect(t, "GET", "/api/requests", "", 200, "")["requests"].([]any)) != 3 {
		t.Fatal("effacé")
	}
	c.expect(t, "DELETE", "/api/logs", body(codes[0]), 204, "")
}

// TestStolenPassword : qui n'a que le mot de passe peut bloquer la connexion, mais ni les
// actions d'une session ouverte, ni la connexion une fois le mot de passe changé ; et le
// journal le dit, une fois.
func TestStolenPassword(t *testing.T) {
	c, _, _, now := signedIn(t)
	p, codes := enroll(t, c, adminPassword, now)
	thief := &client{h: c.h, remote: "192.168.1.66:9"}
	for range 5 {
		thief.expect(t, "POST", "/api/login/code", second(firstStep(t, thief, loginBody), ""), 401, "code_required") // pas un essai
	}
	for range 5 {
		thief.expect(t, "POST", "/api/login/code", second(firstStep(t, thief, loginBody), "000000"), 401, "bad_code")
	}
	for range 3 {
		thief.expect(t, "POST", "/api/login/code", second(firstStep(t, thief, loginBody), "000000"), 429, "code_throttled")
	}
	if audit := c.list(t, "/api/audit"); strings.Count(audit, "user.2fa.blocked") != 1 || !strings.Contains(audit, "192.168.1.66") {
		t.Fatal(audit)
	}
	c.expect(t, "POST", "/api/me/password", `{"current":"`+adminPassword+`","new":"`+newPassword+`","code":"`+p.code(t)+`"}`, 200, "")
	owner := &client{h: c.h, remote: c.remote}
	owner.expect(t, "POST", "/api/login/code", second(firstStep(t, owner, strings.Replace(loginBody, adminPassword, newPassword, 1)), codes[0]), 200, "")
	thief.expect(t, "POST", "/api/login", loginBody, 401, "invalid_credentials")
}

// TestCodesLeft : une action confirmée par un code de secours dit combien il en reste, même
// si elle échoue ensuite.
func TestCodesLeft(t *testing.T) {
	c, _, _, now := signedIn(t)
	p, codes := enroll(t, c, adminPassword, now)
	ask := func(path, body, want string) {
		t.Helper()
		if got := c.post(path, "application/json", strings.NewReader(body)).Header().Get("X-Recovery-Codes"); got != want {
			t.Fatalf("%q, attendu %q", got, want)
		}
	}
	creds := func(code string) string { return `{"password":"` + adminPassword + `","code":"` + code + `"}` }
	ask("/api/users/99/second-factor/disable", creds(codes[0]), "9") // compte inconnu
	ask("/api/users/99/second-factor/disable", creds(p.code(t)), "")
	ask("/api/users/99/second-factor/disable", creds(codes[0]), "")
}
