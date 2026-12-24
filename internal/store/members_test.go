package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"gatewarden/internal/host"
)

// addMember crée un membre local actif.
func addMember(t *testing.T, s *Store, name string, groups ...string) Member {
	t.Helper()
	m := Member{Name: name, Groups: groups, Enabled: true}
	m.Normalize()
	if err := write(s, func(tx *sql.Tx) error { return CreateMember(tx, &m) }); err != nil {
		t.Fatal(err)
	}
	return m
}

// addSession ouvre une session du portail à m.
func addSession(t *testing.T, s *Store, m Member, token string, now time.Time) {
	t.Helper()
	err := write(s, func(tx *sql.Tx) error {
		_, err := CreateMemberSession(tx, MemberSession{TokenHash: token, MemberID: m.ID, CreatedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// count compte les lignes de table.
func count(t *testing.T, s *Store, table string) (n int) {
	t.Helper()
	if err := s.db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestMemberValidation : la forme des noms et des groupes, qui partent dans des
// en-têtes HTTP.
func TestMemberValidation(t *testing.T) {
	for name, c := range map[string]struct {
		m    Member
		want string
	}{
		"minimal":       {Member{Name: " Alice "}, ""},
		"complet":       {Member{Name: "a.b-c_9", DisplayName: "Zoé", Email: "Z@a.fr", Groups: []string{"Les amis"}}, ""},
		"vide":          {Member{}, "name"},
		"espace":        {Member{Name: "a b"}, "name"},
		"accent":        {Member{Name: "zoé"}, "name"},
		"courriel":      {Member{Name: "a", Email: "x"}, "email"},
		"saut de ligne": {Member{Name: "a", DisplayName: "a\r\nb"}, "displayName"},
		"virgule":       {Member{Name: "a", Groups: []string{"a,b"}}, "groups"},
		"groupe vide":   {Member{Name: "a", Groups: []string{" "}}, "groups"},
	} {
		c.m.Normalize()
		got := ""
		for _, e := range c.m.Validate() {
			got += e.Field
		}
		if got != c.want {
			t.Errorf("%s : %q", name, got)
		}
	}
	m := Member{Name: "ALICE", Groups: []string{"b", "a", "b"}}
	m.Normalize()
	if m.Name != "alice" || m.DisplayName != "alice" || m.Source != MemberLocal || !slices.Equal(m.Groups, []string{"a", "b"}) {
		t.Fatalf("%+v", m)
	}
}

// TestMemberRoundTrip : création, lecture, modification, conflit de version et de
// nom.
func TestMemberRoundTrip(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	alice := addMember(t, s, "alice", "famille")
	if err := write(s, func(tx *sql.Tx) error { return CreateMember(tx, &Member{Name: "alice"}) }); !errors.Is(err, ErrNameTaken) {
		t.Fatal(err)
	}
	list, err := s.ListMembers(t.Context())
	if err != nil || len(list) != 1 || !reflect.DeepEqual(list[0], alice) {
		t.Fatalf("%+v %v", list, err)
	}
	alice.DisplayName = "Alice A."
	if err := write(s, func(tx *sql.Tx) error { return UpdateMember(tx, &alice) }); err != nil || alice.Version != 2 {
		t.Fatal(err, alice.Version)
	}
	stale := alice
	stale.Version = 1
	if err := write(s, func(tx *sql.Tx) error { return UpdateMember(tx, &stale) }); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
}

// TestMemberDeletion : partir ou être désactivé ferme les sessions sur-le-champ,
// un identifiant ne resert jamais, et une règle qui perd son dernier admis
// n'admet plus personne.
func TestMemberDeletion(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	now := time.Unix(1000, 0)
	alice, bob := addMember(t, s, "alice"), addMember(t, s, "bob")
	h := sample("a.fr")
	h.Access, h.AccessMembers = host.AccessSelected, []int64{bob.ID}
	if err := write(s, func(tx *sql.Tx) error { return CreateHost(tx, h) }); err != nil {
		t.Fatal(err)
	}
	addSession(t, s, alice, "a", now)
	addSession(t, s, bob, "b", now)
	alice.Enabled = false
	if err := write(s, func(tx *sql.Tx) error { return UpdateMember(tx, &alice) }); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, "member_sessions"); n != 1 {
		t.Fatalf("%d sessions après la désactivation", n)
	}
	if err := write(s, func(tx *sql.Tx) error { return DeleteMember(tx, bob.ID, bob.Version) }); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, "member_sessions"); n != 0 {
		t.Fatalf("%d sessions après la suppression", n)
	}
	got, err := s.GetHost(t.Context(), h.ID)
	if err != nil || got.Access != host.AccessSelected || len(got.AccessMembers) != 0 {
		t.Fatalf("%+v %v", got.Protection, err)
	}
	if carol := addMember(t, s, "carol"); carol.ID <= bob.ID {
		t.Fatal("identifiant réutilisé")
	}
}

// TestAccessRoundTrip : la règle d'accès d'un hôte est relue telle quelle.
func TestAccessRoundTrip(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "gw.db"))
	h := sample("a.fr")
	h.Protection = host.Protection{Access: host.AccessSelected, AccessGroups: []string{"famille"}, AccessMembers: []int64{4}, AccessPasskey: true, AccessPaths: []string{"/api/"}}
	if err := write(s, func(tx *sql.Tx) error { return CreateHost(tx, h) }); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetHost(t.Context(), h.ID)
	if err != nil || !reflect.DeepEqual(got.Protection, h.Protection) {
		t.Fatalf("%+v %v", got.Protection, err)
	}
	h.AccessGroups, h.AccessPaths = []string{}, []string{}
	if err := write(s, func(tx *sql.Tx) error { return UpdateHost(tx, h) }); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.GetHost(t.Context(), h.ID); !reflect.DeepEqual(got.Protection, h.Protection) {
		t.Fatalf("%+v", got.Protection)
	}
}
