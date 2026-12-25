package host

import (
	"reflect"
	"strings"
	"testing"
)

// TestPage : la page n'existe que pour un domaine en 404, dans des limites, et le journal
// ne recopie pas son HTML.
func TestPage(t *testing.T) {
	page := Page{Title: " Fermé ", Message: "\nÀ bientôt\n", HTML: " \n "}
	h := Host{Kind: KindNotFound, Domains: []string{"a.fr"}, TLS: TLSInternal, Page: page}
	h.Normalize()
	if h.Page != (Page{Title: "Fermé", Message: "À bientôt"}) || h.Validate() != nil {
		t.Fatalf("%+v %v", h.Page, h.Validate())
	}
	redirect := h
	redirect.Kind = KindRedirect
	if redirect.Normalize(); redirect.Page != (Page{}) {
		t.Error(redirect.Page)
	}

	limit := h
	limit.Page = Page{strings.Repeat("é", MaxPageTitle), strings.Repeat("é", MaxPageMessage), strings.Repeat("a", MaxPageHTML)}
	if got := limit.Validate(); got != nil {
		t.Error(got)
	}
	limit.Page = Page{limit.Title + "a", limit.Message + "a", limit.HTML + "a"}
	if got := limit.Validate(); !reflect.DeepEqual(got, []FieldError{{"pageTitle", "page_too_long"}, {"pageMessage", "page_too_long"}, {"pageHtml", "page_too_long"}}) {
		t.Error(got)
	}

	changed := h
	changed.Title, changed.HTML = "Parti", "<p>secret"
	if got := Diff(h, changed); got != "pageTitle: Fermé → Parti; pageHtml: 0 o → 9 o" {
		t.Error(got)
	}
	other := changed
	other.HTML = "<p>autres" // même taille
	if got := Diff(changed, other); got != "pageHtml: 9 o → 9 o" {
		t.Error(got)
	}
}
