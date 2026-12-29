package host

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// TestSecurityDefaults : une saisie qui ignore la sécurité la laisse désactivée,
// avec les limites par défaut.
func TestSecurityDefaults(t *testing.T) {
	h := valid()
	h.Normalize()
	if !reflect.DeepEqual(h.Security, DefaultSecurity()) || h.WAF != WAFOff || h.WAFBodyMiB != 1 || h.WAFFileMiB != 100 {
		t.Fatalf("%+v", h.Security)
	}
	data, _ := json.Marshal(h)
	for _, want := range []string{`"waf":"off"`, `"wafBodyMib":1`, `"wafFileMib":100`, `"wafMethods":false`, `"wafBinary":false`, `"wafExclusions":[]`, `"wafPaths":[]`, `"crowdsec":false`, `"crowdsecPaths":[]`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("%s absent de %s", want, data)
		}
	}
}

// TestNormalizeSecurity : exceptions triées et sans doublon ; une redirection n'a
// pas de réglage de sécurité.
func TestNormalizeSecurity(t *testing.T) {
	h := valid()
	h.WAF, h.WAFExclusions, h.CrowdSec = WAFBlock, []int{942100, 920350, 942100}, true
	h.Normalize()
	if !reflect.DeepEqual(h.WAFExclusions, []int{920350, 942100}) || !h.CrowdSec {
		t.Fatalf("%+v", h.Security)
	}
	h.Kind = KindRedirect
	if h.Normalize(); !reflect.DeepEqual(h.Security, DefaultSecurity()) {
		t.Fatalf("%+v", h.Security)
	}
}

// TestValidateSecurity : bornes et règles qu'on n'a pas le droit d'écarter.
func TestValidateSecurity(t *testing.T) {
	many := make([]int, 101)
	for i := range many {
		many[i] = 942000 + i
	}
	cases := []struct {
		name        string
		change      func(*Host)
		field, code string
	}{
		{"mode", func(h *Host) { h.WAF = "peut-être" }, "waf", "invalid"},
		{"corps négatif", func(h *Host) { h.WAFBodyMiB = -1 }, "wafBodyMib", "invalid_size"},
		{"corps trop grand", func(h *Host) { h.WAFBodyMiB = 17 }, "wafBodyMib", "invalid_size"},
		{"requête trop grande", func(h *Host) { h.WAFFileMiB = 1025 }, "wafFileMib", "invalid_size"},
		{"requête sous le corps", func(h *Host) { h.WAFBodyMiB, h.WAFFileMiB = 5, 4 }, "wafFileMib", "invalid_size"},
		{"règle de décision", func(h *Host) { h.WAFExclusions = []int{949110} }, "wafExclusions", "invalid_rule"},
		{"règle d'initialisation", func(h *Host) { h.WAFExclusions = []int{901001} }, "wafExclusions", "invalid_rule"},
		{"règle de taille", func(h *Host) { h.WAFExclusions = []int{1001} }, "wafExclusions", "invalid_rule"},
		{"chemin", func(h *Host) { h.WAFPaths = []string{"/api"} }, "wafPaths", "invalid_path"},
		{"trop de chemins", func(h *Host) { h.WAFPaths = manyPaths(21) }, "wafPaths", "too_many_choices"},
		{"chemin ignoré", func(h *Host) { h.CrowdSecPaths = []string{"api/"} }, "crowdsecPaths", "invalid_path"},
		{"trop de chemins ignorés", func(h *Host) { h.CrowdSecPaths = manyPaths(21) }, "crowdsecPaths", "too_many_choices"},
		{"trop de règles", func(h *Host) { h.WAFExclusions = many }, "wafExclusions", "too_many"},
	}
	for _, tc := range cases {
		h := valid()
		h.WAF = WAFBlock
		tc.change(&h)
		h.Normalize()
		if errs := h.Validate(); !reflect.DeepEqual(errs, []FieldError{{tc.field, tc.code}}) {
			t.Errorf("%s : %v", tc.name, errs)
		}
	}
	for _, id := range []int{911100, 920350, 944999} {
		h := valid()
		h.WAFExclusions, h.WAFBodyMiB, h.WAFFileMiB = []int{id}, 16, 1024
		h.Normalize()
		if errs := h.Validate(); len(errs) != 0 {
			t.Errorf("%d : %v", id, errs)
		}
	}
}

// TestDiffSecurity : l'audit montre les réglages de sécurité modifiés.
func TestDiffSecurity(t *testing.T) {
	old := valid()
	old.Normalize()
	new := old
	new.WAF, new.WAFExclusions, new.CrowdSec = WAFBlock, []int{942100, 942200}, true
	if got := Diff(old, new); got != "waf: off → block; wafExclusions: [] → [942100 942200]; crowdsec: false → true" {
		t.Fatalf("%q", got)
	}
}
