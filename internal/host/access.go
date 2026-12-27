package host

import (
	"regexp"
	"slices"
	"strings"
)

// AccessMode dit qui peut ouvrir un site.
type AccessMode string

// Règles d'accès d'un hôte.
const (
	AccessPublic   AccessMode = "public"   // tout le monde, sans connexion
	AccessMembers  AccessMode = "members"  // tous les membres
	AccessSelected AccessMode = "selected" // les groupes et membres choisis
)

// Bornes des règles d'accès.
const (
	maxAccess = 100 // groupes, et membres, admis sur un site
	maxPaths  = 20
)

// PortalPath préfixe les adresses que le portail se réserve sur chaque site
// protégé.
const PortalPath = "/.gatewarden/"

// groupRE accepte un nom de groupe : il part dans un en-tête HTTP, séparé des
// autres par des virgules.
var groupRE = regexp.MustCompile(`^[^,\p{C}]{1,64}$`)

// pathRE accepte un chemin exempté. Rien d'encodé, ni de séparateur inhabituel :
// il ne doit pouvoir s'écrire que d'une façon.
var pathRE = regexp.MustCompile(`^(/[A-Za-z0-9._~@!$&'()+,=:-]+)+/$`)

// Protection est la règle d'accès d'un proxy.
type Protection struct {
	Access        AccessMode `json:"access"`
	AccessGroups  []string   `json:"accessGroups"`  // admis, avec AccessSelected
	AccessMembers []int64    `json:"accessMembers"` // admis, avec AccessSelected
	AccessPasskey bool       `json:"accessPasskey"` // exige une session ouverte par passkey
	AccessPaths   []string   `json:"accessPaths"`   // ouverts à tous, sans identité transmise
}

// DefaultProtection renvoie la règle d'un hôte neuf : public.
func DefaultProtection() Protection {
	return Protection{Access: AccessPublic, AccessGroups: []string{}, AccessMembers: []int64{}, AccessPaths: []string{}}
}

// Protected dit si le site demande une connexion. Une règle inconnue en demande
// une : dans le doute, l'accès est refusé.
func (p Protection) Protected() bool { return p.Access != "" && p.Access != AccessPublic }

// ValidGroup dit si name peut nommer un groupe.
func ValidGroup(name string) bool {
	return groupRE.MatchString(name) && strings.TrimSpace(name) == name
}

// cleanList renvoie une copie triée et sans doublon de list.
func cleanList(list []string) []string {
	out := []string{}
	for _, s := range list {
		out = append(out, strings.TrimSpace(s))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// normalize complète la règle, et vide ce qui n'a pas de sens avec elle.
func (p *Protection) normalize() {
	if p.Access == "" || p.Access == AccessPublic {
		*p = DefaultProtection()
		return
	}
	p.AccessGroups, p.AccessPaths = cleanList(p.AccessGroups), cleanList(p.AccessPaths)
	p.AccessMembers = append([]int64{}, p.AccessMembers...)
	slices.Sort(p.AccessMembers)
	p.AccessMembers = slices.Compact(p.AccessMembers)
	if p.Access == AccessMembers {
		p.AccessGroups, p.AccessMembers = []string{}, []int64{}
	}
}

// validateAccess signale par add la règle d'accès refusée de h.
func (h Host) validateAccess(add func(field, code string)) {
	if !h.Protected() {
		return
	}
	switch {
	case h.Access != AccessMembers && h.Access != AccessSelected:
		add("access", "invalid")
	case h.TLS == TLSNone:
		// Le cookie de session circulerait en clair.
		add("access", "needs_tls")
	case h.Access == AccessSelected && len(h.AccessGroups)+len(h.AccessMembers) == 0:
		add("access", "nobody")
	}
	if len(h.AccessGroups) > maxAccess {
		add("accessGroups", "too_many_choices")
	} else if slices.ContainsFunc(h.AccessGroups, func(g string) bool { return !ValidGroup(g) }) {
		add("accessGroups", "invalid")
	}
	if len(h.AccessMembers) > maxAccess {
		add("accessMembers", "too_many_choices")
	} else if slices.ContainsFunc(h.AccessMembers, func(id int64) bool { return id <= 0 }) {
		add("accessMembers", "invalid")
	}
	validatePaths("accessPaths", h.AccessPaths, add)
}

// validatePaths signale par add les chemins exemptés d'une protection qui sont refusés.
func validatePaths(field string, paths []string, add func(field, code string)) {
	if len(paths) > maxPaths {
		add(field, "too_many_choices")
	} else if slices.ContainsFunc(paths, func(p string) bool { return !validPath(p) }) {
		add(field, "invalid_path")
	}
}

// AmbiguousPath est ce que ne peut pas contenir, en minuscules, l'adresse d'une requête
// exemptée d'une protection : la cible pourrait y lire un autre chemin que nous. Une adresse
// qui finit par « /. » est dans le même cas.
var AmbiguousPath = []string{"..", "//", "/./", ";", `\`, "%2e", "%2f", "%5c", "%3b", "%25", "%0", "%1", "%7f"}

// validPath dit si p peut être exempté d'une protection.
func validPath(p string) bool {
	return len(p) <= 200 && pathRE.MatchString(p) && !strings.Contains(p, "/./") && !strings.Contains(p, "/../") &&
		!strings.HasPrefix(strings.ToLower(p), PortalPath)
}

// validatePortal signale par add ce qui ne convient pas à un portail : ses cookies
// et ses passkeys ne valent que pour un nom exact, en HTTPS.
func (h Host) validatePortal(add func(field, code string)) {
	if len(h.Domains) > 1 || (len(h.Domains) == 1 && strings.HasPrefix(h.Domains[0], "*.")) {
		add("domains", "portal_one_domain")
	}
	if h.TLS == TLSNone {
		add("tls", "needs_tls")
	}
}

// PortalMissing dit si un site actif parmi all demande une connexion sans qu'un
// portail actif ne permette de l'ouvrir.
func PortalMissing(all []Host) bool {
	active := func(match func(Host) bool) bool {
		return slices.ContainsFunc(all, func(h Host) bool { return h.Enabled && match(h) })
	}
	return active(func(h Host) bool { return h.Protected() }) && !active(func(h Host) bool { return h.Kind == KindPortal })
}

// PortalErrors dit ce qui ne va pas entre h, qui vient d'être enregistré, et
// l'ensemble des hôtes, h compris.
func PortalErrors(h Host, all []Host) []FieldError {
	if h.Kind == KindPortal && slices.ContainsFunc(all, func(x Host) bool { return x.ID != h.ID && x.Kind == KindPortal }) {
		return []FieldError{{"kind", "portal_exists"}}
	}
	switch {
	case !PortalMissing(all):
		return nil
	case h.Protected() && h.Enabled:
		return []FieldError{{"access", "needs_portal"}}
	case h.Kind == KindPortal:
		return []FieldError{{"enabled", "portal_in_use"}}
	default:
		return []FieldError{{"kind", "portal_in_use"}}
	}
}
