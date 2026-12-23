package dnsprovider

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// examples renvoie les valeurs factices d'un fournisseur.
func examples(p Provider) map[string]string {
	out := map[string]string{}
	for _, f := range p.Fields {
		out[f.Key] = f.Example
	}
	return out
}

// TestCatalog : 22 fournisseurs, sans doublon, chacun avec un secret.
func TestCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range All() {
		if seen[p.ID] || p.Name == "" {
			t.Error(p.ID, "doublon ou sans nom")
		}
		seen[p.ID] = true
		secret := false
		for _, f := range p.Fields {
			secret = secret || f.Secret
			if f.Example == "" {
				t.Error(p.ID, f.Key, "sans exemple")
			}
		}
		if !secret {
			t.Error(p.ID, "sans secret")
		}
		if errs := Check(p.ID, examples(p)); len(errs) != 0 {
			t.Error(p.ID, errs)
		}
	}
	if len(seen) != 22 || !seen["ovh"] || !seen["gandi"] || !seen["rfc2136"] {
		t.Fatal(len(seen), seen)
	}
}

// TestCheck : clés inconnues, champs absents, variables Caddy et tailles.
func TestCheck(t *testing.T) {
	code := func(id string, values map[string]string) string {
		errs := Check(id, values)
		if len(errs) == 0 {
			return ""
		}
		return errs[0].Field + " " + errs[0].Code
	}
	for name, tc := range map[string]struct{ got, want string }{
		"fournisseur":  {code("nimporte", nil), "provider invalid"},
		"absent":       {code("gandi", map[string]string{}), "bearer_token required"},
		"clé inconnue": {code("gandi", map[string]string{"bearer_token": "x", "autre": "y"}), "autre invalid"},
		"variable":     {code("gandi", map[string]string{"bearer_token": "{file./etc/shadow}"}), "bearer_token invalid"},
		"accolade":     {code("gandi", map[string]string{"bearer_token": `abcd\}efgh`}), "bearer_token invalid"},
		"trop long":    {code("gandi", map[string]string{"bearer_token": strings.Repeat("a", 5000)}), "bearer_token invalid"},
		"fichier JSON": {code("googleclouddns", map[string]string{"gcp_project": "p", "gcp_application_default": `{"type":"service_account","client_email":"a@b.test","private_key":"K"}`}), ""},
		"facultatif":   {code("cloudflare", map[string]string{"api_token": "x"}), ""},
	} {
		if tc.got != tc.want {
			t.Errorf("%s : %q, attendu %q", name, tc.got, tc.want)
		}
	}
}

// TestCaddyAcceptsEveryProvider : le vrai Caddy connaît chaque module et chaque
// nom de réglage.
func TestCaddyAcceptsEveryProvider(t *testing.T) {
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Fatal("le binaire caddy est requis : lancer sh scripts/test.sh")
	}
	key := filepath.Join(t.TempDir(), "gcp.json")
	os.WriteFile(key, []byte(`{}`), 0o600)
	for _, p := range All() {
		provider := map[string]any{"name": p.ID}
		for _, f := range p.Fields {
			provider[f.Key] = f.Example
			if f.File {
				provider[f.Key] = key
			}
		}
		data, _ := json.Marshal(map[string]any{"apps": map[string]any{"tls": map[string]any{"automation": map[string]any{"policies": []any{
			map[string]any{"subjects": []string{"*.a.test"}, "issuers": []any{map[string]any{"module": "acme",
				"challenges": map[string]any{"dns": map[string]any{"provider": provider}}}}}}}}}})
		dir := t.TempDir()
		file := filepath.Join(dir, "c.json")
		os.WriteFile(file, data, 0o600)
		cmd := exec.Command(bin, "validate", "--config", file)
		cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			t.Errorf("%s : %s", p.ID, lines[len(lines)-1])
		}
	}
}

// TestServiceAccountOnly : une « clé » Google d'un autre type ferait lire des
// fichiers par Caddy et les enverrait ailleurs ; elle est refusée, et le fichier
// écrit ne garde que les champs d'un compte de service, envoyés à Google.
func TestServiceAccountOnly(t *testing.T) {
	bad := []string{
		`{"type":"external_account","token_url":"https://x.test/","credential_source":{"file":"/data/gatewarden.db"}}`,
		`{"type":"impersonated_service_account"}`,
		`{"type":"service_account"}`,
		`[1]`, `pas du JSON`,
	}
	for _, key := range bad {
		if errs := Check("googleclouddns", map[string]string{"gcp_project": "p", "gcp_application_default": key}); len(errs) != 1 {
			t.Error(key, errs)
		}
		if _, ok := ServiceAccountKey(key); ok {
			t.Error("accepté :", key)
		}
	}
	got, ok := ServiceAccountKey(`{"type":"service_account","client_email":"a@b.test","private_key":"K","private_key_id":"i",` +
		`"token_uri":"https://x.test/","universe_domain":"x.test","credential_source":{"file":"/etc/passwd"}}`)
	want := `{"client_email":"a@b.test","private_key":"K","private_key_id":"i","token_uri":"https://oauth2.googleapis.com/token","type":"service_account"}`
	if !ok || got != want {
		t.Fatal(got, ok)
	}
}

// TestRedactUnescapedJSON : les journaux de Caddy laissent « & < > » tels quels
// dans un JSON qui échappe par ailleurs les guillemets.
func TestRedactUnescapedJSON(t *testing.T) {
	r := &Redactor{}
	r.Add(`ab"cd&ef<gh`)
	if got := r.Redact(`{"error":"token 'ab\"cd&ef<gh' refused"}`); strings.Contains(got, "cd&ef") {
		t.Fatal(got)
	}
}
