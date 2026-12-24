package directory

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"gatewarden/internal/store"
)

// person est une entrée de l'annuaire factice.
type person struct {
	dn, password string
	attributes   map[string][]string
}

// fake est un annuaire factice : il répond aux recherches par found, et note les
// filtres reçus et les identités présentées.
type fake struct {
	url     string
	found   func(filter string) []person
	filters chan string
	binds   atomic.Int32
	code    uint16 // résultat des recherches
	silent  atomic.Bool
}

// reader est le compte de lecture.
var reader = person{dn: "cn=lecture,dc=a,dc=fr", password: "secret de lecture"}

// alice est la personne des tests.
var alice = person{"uid=alice,ou=people,dc=a,dc=fr", "secret d'alice", map[string][]string{
	"entryUUID": {"11111111-aaaa"}, "uid": {"Alice"}, "cn": {"Alice Martin"}, "mail": {"alice@a.fr"},
	"memberOf": {"cn=Famille,ou=groups,dc=a,dc=fr", "cn=a\\,b,ou=groups,dc=a,dc=fr", "bureau"}}}

// newFake démarre un annuaire où tout filtre trouve people.
func newFake(t *testing.T, people ...person) *fake {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f := &fake{url: "ldap://" + l.Addr().String(), filters: make(chan string, 100)}
	f.found = func(string) []person { return people }
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c, people)
		}
	}()
	return f
}

// serve répond aux demandes d'une connexion.
func (f *fake) serve(c net.Conn, people []person) {
	defer c.Close()
	for {
		p, err := ber.ReadPacket(c)
		if err != nil {
			return
		}
		if f.silent.Load() {
			continue
		}
		id, op := p.Children[0].Value.(int64), p.Children[1]
		send := func(body *ber.Packet) {
			m := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
			m.AppendChild(body)
			c.Write(m.Bytes())
		}
		result := func(tag ber.Tag, code uint16) {
			b := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
			b.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
			b.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
			b.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
			send(b)
		}
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			f.binds.Add(1)
			dn, password := op.Children[1].Value.(string), op.Children[2].Data.String()
			ok := slices.ContainsFunc(append(people, reader), func(p person) bool { return p.dn == dn && p.password == password })
			if ok {
				result(ldap.ApplicationBindResponse, 0)
			} else {
				result(ldap.ApplicationBindResponse, ldap.LDAPResultInvalidCredentials)
			}
		case ldap.ApplicationSearchRequest:
			filter, _ := ldap.DecompileFilter(op.Children[6])
			f.filters <- filter
			for _, p := range f.found(filter) {
				b := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
				b.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, p.dn, ""))
				all := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				for name, values := range p.attributes {
					a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
					a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
					set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
					for _, v := range values {
						set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
					}
					a.AppendChild(set)
					all.AppendChild(a)
				}
				b.AppendChild(all)
				send(b)
			}
			result(ldap.ApplicationSearchResultDone, f.code)
		default:
			return
		}
	}
}

// client renvoie un client réglé pour f.
func (f *fake) client() client {
	return client{store.Directory{Enabled: true, URL: f.url, BindDN: reader.dn, Password: reader.password, Base: "dc=a,dc=fr",
		Filter: "(&(objectClass=person)(|(uid=%s)(mail=%s)))", AttrID: "entryUUID", AttrName: "uid", AttrDisplay: "cn", AttrMail: "mail", AttrGroups: "memberOf"}}
}

// TestLogin : la bonne personne avec le bon mot de passe, et rien d'autre.
func TestLogin(t *testing.T) {
	f := newFake(t, alice)
	c := f.client()
	m, err := c.login(t.Context(), "alice", alice.password)
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != "alice" || m.DisplayName != "Alice Martin" || m.Email != "alice@a.fr" || m.ExternalID != "11111111-aaaa" || m.Source != store.MemberLDAP ||
		!slices.Equal(m.Groups, []string{"Famille", "bureau"}) {
		t.Fatalf("%+v", m)
	}
	<-f.filters
	if _, err := c.login(t.Context(), "alice", "faux"); err != ErrDenied {
		t.Fatal(err)
	}
	<-f.filters
	before := f.binds.Load()
	if _, err := c.login(t.Context(), "alice", ""); err != ErrDenied || f.binds.Load() != before {
		t.Fatal("mot de passe vide présenté à l'annuaire", err)
	}
	c.login(t.Context(), "*)(uid=*", "x")
	if got := <-f.filters; strings.Contains(got, "(uid=*)") {
		t.Fatal("saisie non échappée", got)
	}
}

// TestLoginNobodyOrMany : aucune ou plusieurs personnes, personne n'entre.
func TestLoginNobodyOrMany(t *testing.T) {
	if _, err := newFake(t).client().login(t.Context(), "x", "y"); err != ErrDenied {
		t.Fatal(err)
	}
	twin := alice
	twin.dn = "uid=alice,ou=autres,dc=a,dc=fr"
	f := newFake(t, alice, twin)
	if _, err := f.client().login(t.Context(), "alice", alice.password); err != ErrAmbiguous {
		t.Fatal(err)
	}
	f = newFake(t, alice)
	f.code = ldap.LDAPResultSizeLimitExceeded
	if _, err := f.client().login(t.Context(), "alice", alice.password); err != ErrAmbiguous {
		t.Fatal(err)
	}
}

// TestUnavailable : une panne n'est jamais prise pour un refus, ni l'inverse.
func TestUnavailable(t *testing.T) {
	code := func(c client) string {
		_, err := c.login(t.Context(), "alice", alice.password)
		var f *Failure
		if !errors.Is(err, ErrUnavailable) || !errors.As(err, &f) {
			t.Fatal(err)
		}
		return f.Code
	}
	down := newFake(t, alice).client()
	down.URL = "ldap://127.0.0.1:1"
	if got := code(down); got != "directory_unreachable" {
		t.Error(got)
	}
	wrong := newFake(t, alice).client()
	wrong.Password = "périmé"
	if got := code(wrong); got != "directory_bind" {
		t.Error(got)
	}
	f := newFake(t, alice)
	f.code = ldap.LDAPResultNoSuchObject
	if got := code(f.client()); got != "directory_search" {
		t.Error(got)
	}
	f = newFake(t, alice)
	f.code = ldap.LDAPResultReferral // jamais suivi
	if got := code(f.client()); got != "directory_search" {
		t.Error(got)
	}
	noID := newFake(t, alice).client()
	noID.AttrID = "objectSid"
	if got := code(noID); got != "directory_person" {
		t.Error(got)
	}
}

// TestSlow : un annuaire muet est abandonné.
func TestSlow(t *testing.T) {
	f := newFake(t, alice)
	f.silent.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := f.client().login(ctx, "alice", alice.password); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatal(d)
	}
}

// TestLookup : relecture par identifiant stable, octets quelconques compris, et
// toujours sous le filtre de connexion.
func TestLookup(t *testing.T) {
	bob := person{"cn=bob,dc=a,dc=fr", "x", map[string][]string{"objectGUID": {"\x01\xff*"}, "uid": {"bob"}}}
	f := newFake(t, bob)
	c := f.client()
	c.AttrID = "objectGUID"
	m, err := c.byName(t.Context(), "bob")
	if err != nil || m.ExternalID != "0x01ff2a" || m.DisplayName != "bob" {
		t.Fatal(m, err)
	}
	<-f.filters
	if _, err := c.lookup(t.Context(), m.ExternalID); err != nil {
		t.Fatal(err)
	}
	if got := <-f.filters; !strings.Contains(got, "(objectGUID=\x01\\ff\\2a)") || !strings.Contains(got, "(uid=*)") || !strings.Contains(got, "(objectClass=person)") {
		t.Fatal(got)
	}
	f.found = func(string) []person { return nil }
	if _, err := c.lookup(t.Context(), m.ExternalID); err != ErrDenied {
		t.Fatal(err)
	}
}

// TestGroupSearch : sans memberOf, les groupes sont cherchés par le DN.
func TestGroupSearch(t *testing.T) {
	f := newFake(t, alice)
	f.found = func(filter string) []person {
		if strings.HasPrefix(filter, "(member=") {
			return []person{{dn: "cn=famille,dc=a,dc=fr"}, {dn: "cn=amis,dc=a,dc=fr"}}
		}
		return []person{alice}
	}
	c := f.client()
	c.GroupFilter = "(member=%s)"
	m, err := c.login(t.Context(), "alice", alice.password)
	if err != nil || !slices.Equal(m.Groups, []string{"amis", "famille"}) {
		t.Fatal(m.Groups, err)
	}
}

// TestCheck : réglages refusés.
func TestCheck(t *testing.T) {
	ok := (&fake{url: "ldaps://ldap.a.fr"}).client().Directory
	if errs := Check(ok); errs != nil {
		t.Fatal(errs)
	}
	ok.Filter = "(&(objectCategory=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|(sAMAccountName=%s)(mail=%s)))" // Active Directory
	if errs := Check(ok); errs != nil {
		t.Fatal(errs)
	}
	for want, change := range map[string]func(*store.Directory){
		"url:invalid_ldap_url":         func(d *store.Directory) { d.URL = "http://a.fr" },
		"startTls:starttls_with_ldaps": func(d *store.Directory) { d.StartTLS = true },
		"ca:invalid_certificate":       func(d *store.Directory) { d.CA = "x" },
		"base:invalid_dn":              func(d *store.Directory) { d.Base = "x" },
		"password:required":            func(d *store.Directory) { d.Password = "" },
		"filter:invalid_filter":        func(d *store.Directory) { d.Filter = "(uid=alice)" },
		"groupFilter:invalid_filter":   func(d *store.Directory) { d.GroupFilter = "(member=%s" },
		"attrId:required":              func(d *store.Directory) { d.AttrID = "" },
		"attrMail:invalid":             func(d *store.Directory) { d.AttrMail = "a)(b" },
	} {
		d := ok
		change(&d)
		if errs := Check(d); len(errs) != 1 || errs[0].Field+":"+errs[0].Code != want {
			t.Errorf("%s : %v", want, errs)
		}
		d.Enabled = false
		if errs := Check(d); errs != nil {
			t.Errorf("%s : refusé alors que l'annuaire est désactivé", want)
		}
	}
}
