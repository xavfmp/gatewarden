// Package directory interroge un annuaire LDAP, en lecture seule : il vérifie un mot
// de passe et relit les groupes d'une personne. Il est facultatif.
//
// Les renvois vers d'autres serveurs ne sont jamais suivis, et chaque opération a
// cinq secondes en tout : un annuaire lent ne retient pas le portail.
package directory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// timeout borne une opération, connexion comprise.
const timeout = 5 * time.Second

// Refus et pannes.
var (
	ErrDenied      = errors.New("personne inconnue ou mot de passe refusé")
	ErrAmbiguous   = errors.New("plusieurs personnes portent ce nom")
	ErrUnavailable = errors.New("annuaire indisponible")
)

// Failure est une panne ; Code dit laquelle, pour l'interface.
type Failure struct {
	Code string // directory_unreachable, directory_bind, directory_search ou directory_person
	Err  error
}

// Error décrit la panne.
func (f *Failure) Error() string { return f.Err.Error() }

// Is range toute panne sous ErrUnavailable.
func (f *Failure) Is(target error) bool { return target == ErrUnavailable }

// client applique les réglages de l'annuaire.
type client struct{ store.Directory }

// connect ouvre une connexion et s'y présente avec le compte de lecture. La
// connexion est coupée à la fin de ctx.
func (c client) connect(ctx context.Context) (*ldap.Conn, error) {
	fail := func(code string, err error) (*ldap.Conn, error) { return nil, &Failure{code, err} }
	u, err := url.Parse(c.URL)
	if err != nil {
		return fail("directory_unreachable", err)
	}
	config := &tls.Config{ServerName: u.Hostname()}
	if c.CA != "" {
		config.RootCAs = x509.NewCertPool()
		config.RootCAs.AppendCertsFromPEM([]byte(c.CA))
	}
	conn, err := ldap.DialURL(c.URL, ldap.DialWithDialer(&net.Dialer{Timeout: timeout}), ldap.DialWithTLSConfig(config))
	if err != nil {
		return fail("directory_unreachable", err)
	}
	context.AfterFunc(ctx, func() { conn.Close() })
	conn.SetTimeout(timeout)
	if c.StartTLS {
		if err := conn.StartTLS(config); err != nil {
			conn.Close()
			return fail("directory_unreachable", err)
		}
	}
	if c.BindDN != "" {
		err = conn.Bind(c.BindDN, c.Password)
	} else {
		err = conn.UnauthenticatedBind("")
	}
	if err != nil {
		conn.Close()
		return fail("directory_bind", err)
	}
	return conn, nil
}

// find cherche la personne que filter désigne.
func (c client) find(conn *ldap.Conn, filter string) (*ldap.Entry, error) {
	attributes := []string{}
	for _, a := range []string{c.AttrID, c.AttrName, c.AttrDisplay, c.AttrMail, c.AttrGroups} {
		if a != "" {
			attributes = append(attributes, a)
		}
	}
	// Deux résultats suffisent à savoir que la réponse est ambiguë.
	res, err := conn.Search(ldap.NewSearchRequest(c.Base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(timeout.Seconds()), false, filter, attributes, nil))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return nil, ErrAmbiguous
	}
	if err != nil {
		return nil, &Failure{"directory_search", err}
	}
	switch len(res.Entries) {
	case 0:
		return nil, ErrDenied
	case 1:
		return res.Entries[0], nil
	}
	return nil, ErrAmbiguous
}

// login vérifie le mot de passe de name et renvoie la personne.
func (c client) login(ctx context.Context, name, password string) (store.Member, error) {
	// Beaucoup d'annuaires acceptent un mot de passe vide comme une visite anonyme.
	if name == "" || password == "" {
		return store.Member{}, ErrDenied
	}
	return c.person(ctx, strings.ReplaceAll(c.Filter, "%s", ldap.EscapeFilter(name)), func(conn *ldap.Conn, dn string) error {
		err := conn.Bind(dn, password)
		if ldap.IsErrorAnyOf(err, ldap.LDAPResultInvalidCredentials, ldap.LDAPResultInvalidDNSyntax, ldap.LDAPResultUnwillingToPerform,
			ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultInappropriateAuthentication, ldap.LDAPResultConstraintViolation) {
			return ErrDenied
		}
		if err != nil {
			return &Failure{"directory_bind", err}
		}
		return nil
	})
}

// lookup relit la personne dont l'identifiant stable est id. Elle doit encore
// répondre au filtre de connexion, qui peut exclure les comptes désactivés.
func (c client) lookup(ctx context.Context, id string) (store.Member, error) {
	value := ldap.EscapeFilter(id)
	if raw, err := hex.DecodeString(strings.TrimPrefix(id, "0x")); err == nil && strings.HasPrefix(id, "0x") {
		value = ""
		for _, b := range raw {
			value += fmt.Sprintf(`\%02x`, b)
		}
	}
	return c.person(ctx, "(&("+c.AttrID+"="+value+")"+strings.ReplaceAll(c.Filter, "%s", "*")+")", nil)
}

// byName cherche une personne par son nom, sans vérifier de mot de passe.
func (c client) byName(ctx context.Context, name string) (store.Member, error) {
	return c.person(ctx, strings.ReplaceAll(c.Filter, "%s", ldap.EscapeFilter(name)), nil)
}

// person cherche la personne que filter désigne et lit ses groupes ; verify, s'il
// est donné, contrôle ensuite son mot de passe.
func (c client) person(ctx context.Context, filter string, verify func(conn *ldap.Conn, dn string) error) (store.Member, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := c.connect(ctx)
	if err != nil {
		return store.Member{}, err
	}
	defer conn.Close()
	entry, err := c.find(conn, filter)
	if err != nil {
		return store.Member{}, err
	}
	// Les groupes d'abord : le compte de la personne peut ne pas avoir le droit de
	// les lire.
	groups, err := c.groups(conn, entry)
	if err != nil {
		return store.Member{}, err
	}
	if verify != nil {
		if err := verify(conn, entry.DN); err != nil {
			return store.Member{}, err
		}
	}
	return c.member(entry, groups)
}

// groups renvoie les noms des groupes de entry.
func (c client) groups(conn *ldap.Conn, entry *ldap.Entry) ([]string, error) {
	var names []string
	if c.GroupFilter == "" {
		if c.AttrGroups != "" {
			names = entry.GetEqualFoldAttributeValues(c.AttrGroups)
		}
	} else {
		filter := strings.ReplaceAll(c.GroupFilter, "%s", ldap.EscapeFilter(entry.DN))
		res, err := conn.Search(ldap.NewSearchRequest(c.Base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(timeout.Seconds()), false, filter, []string{"cn"}, nil))
		if err != nil {
			return nil, &Failure{"directory_search", err}
		}
		for _, g := range res.Entries {
			names = append(names, g.DN)
		}
	}
	groups := []string{}
	for _, name := range names {
		// Un groupe est le plus souvent désigné par son DN : on garde son nom.
		if dn, err := ldap.ParseDN(name); err == nil && len(dn.RDNs) > 0 && len(dn.RDNs[0].Attributes) > 0 {
			name = dn.RDNs[0].Attributes[0].Value
		}
		if name = strings.TrimSpace(name); host.ValidGroup(name) {
			groups = append(groups, name)
		}
	}
	return groups, nil
}

// member décrit entry comme un membre.
func (c client) member(entry *ldap.Entry, groups []string) (store.Member, error) {
	value := func(attribute string) string {
		if attribute == "" {
			return ""
		}
		return entry.GetEqualFoldAttributeValue(attribute)
	}
	m := store.Member{Name: value(c.AttrName), DisplayName: value(c.AttrDisplay), Email: value(c.AttrMail),
		Groups: groups, Source: store.MemberLDAP, ExternalID: value(c.AttrID), Enabled: true}
	// objectGUID, d'Active Directory, est fait d'octets quelconques.
	if raw := entry.GetEqualFoldRawAttributeValue(c.AttrID); strings.EqualFold(c.AttrID, "objectGUID") || !utf8.Valid(raw) {
		m.ExternalID = "0x" + hex.EncodeToString(raw)
	}
	m.Normalize()
	m.Groups = m.Groups[:min(len(m.Groups), store.MaxGroups)]
	if m.ExternalID == "" || m.ExternalID == "0x" {
		return m, &Failure{"directory_person", fmt.Errorf("attribut %s absent de %s", c.AttrID, entry.DN)}
	}
	// Un détail imparfait n'empêche pas d'entrer ; le nom, si.
	for _, e := range m.Validate() {
		switch e.Field {
		case "email":
			m.Email = ""
		case "displayName":
			m.DisplayName = m.Name
		default:
			return m, &Failure{"directory_person", fmt.Errorf("%s : %s %q ne peut pas servir ici", entry.DN, c.AttrName, m.Name)}
		}
	}
	return m, nil
}

// Check renvoie les réglages refusés. Un annuaire désactivé peut être incomplet.
func Check(d store.Directory) []host.FieldError {
	var errs []host.FieldError
	add := func(field, code string) { errs = append(errs, host.FieldError{Field: field, Code: code}) }
	if !d.Enabled {
		return nil
	}
	u, err := url.Parse(d.URL)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		add("url", "invalid_ldap_url")
	} else if d.StartTLS && u.Scheme == "ldaps" {
		add("startTls", "starttls_with_ldaps")
	}
	if d.CA != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(d.CA)) {
		add("ca", "invalid_certificate")
	}
	if _, err := ldap.ParseDN(d.Base); err != nil || d.Base == "" {
		add("base", "invalid_dn")
	}
	if d.BindDN != "" && d.Password == "" {
		add("password", "required")
	}
	filter := func(field, value string) {
		if _, err := ldap.CompileFilter(strings.ReplaceAll(value, "%s", "x")); err != nil || !strings.Contains(value, "%s") {
			add(field, "invalid_filter")
		}
	}
	filter("filter", d.Filter)
	if d.GroupFilter != "" {
		filter("groupFilter", d.GroupFilter)
	}
	for field, value := range map[string]string{"attrId": d.AttrID, "attrName": d.AttrName, "attrDisplay": d.AttrDisplay, "attrMail": d.AttrMail, "attrGroups": d.AttrGroups} {
		required := field == "attrId" || field == "attrName"
		if required && value == "" {
			add(field, "required")
		} else if strings.ContainsFunc(value, func(r rune) bool {
			return !(r == '-' || r == '.' || r == ';' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z')
		}) {
			add(field, "invalid")
		}
	}
	return errs
}
