package portal

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"gatewarden/internal/directory"
	"gatewarden/internal/host"
	"gatewarden/internal/store"
)

// people est un annuaire en mémoire : nom → personne, tous avec le mot de passe
// password.
type people struct {
	list    map[string]store.Member
	down    atomic.Bool
	lookups atomic.Int32
}

func (d *people) Enabled(context.Context) (bool, error) { return true, nil }
func (d *people) Status() (s directory.Status) {
	if d.down.Load() {
		s.Code = "directory_unreachable"
	}
	return s
}
func (d *people) Login(_ context.Context, name, given string) (store.Member, error) {
	m, ok := d.list[name]
	switch {
	case d.down.Load():
		return m, &directory.Failure{Code: "directory_unreachable", Err: errors.New("panne")}
	case !ok || given != password:
		return m, directory.ErrDenied
	}
	return m, nil
}
func (d *people) Lookup(_ context.Context, id string) (store.Member, error) {
	d.lookups.Add(1)
	if d.down.Load() {
		return store.Member{}, &directory.Failure{Code: "directory_unreachable", Err: errors.New("panne")}
	}
	for _, m := range d.list {
		if m.ExternalID == id {
			return m, nil
		}
	}
	return store.Member{}, directory.ErrDenied
}

// withDirectory donne au portail un annuaire où se trouve carol, du groupe Famille.
func withDirectory(t *testing.T) (*bench, *people) {
	b := newBench(t)
	d := &people{list: map[string]store.Member{"carol": {Name: "carol", DisplayName: "Carol", Groups: []string{"Famille"}, ExternalID: "id-1"}}}
	b.p = New(b.db, Config{Now: b.p.now, Directory: d})
	b.p.failTime = 0
	b.host("a.fr", func(h *host.Host) { h.Access, h.AccessGroups = host.AccessSelected, []string{"famille"} })
	return b, d
}

// find renvoie le membre name.
func (b *bench) find(name string) store.Member {
	b.t.Helper()
	list, err := b.db.ListMembers(b.t.Context())
	if err != nil {
		b.t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(m store.Member) bool { return m.Name == name })
	if i < 0 {
		b.t.Fatal(name, "absent", list)
	}
	return list[i]
}

// TestDirectoryLogin : une personne de l'annuaire entre avec ses groupes et
// apparaît parmi les membres ; un membre local n'est jamais cherché ailleurs.
func TestDirectoryLogin(t *testing.T) {
	b, d := withDirectory(t)
	b.status(b.open("carol", "a.fr").page("a.fr", "/"), 200)
	if m := b.find("carol"); m.Source != store.MemberLDAP || m.DisplayName != "Carol" || m.ExternalID != "id-1" {
		t.Fatal(m)
	}
	b.refused(b.browser().login("carol", "faux"), 401, "invalid_credentials")
	b.refused(b.browser().login("inconnu", password), 401, "invalid_credentials")

	d.list["alice"] = store.Member{Name: "alice", ExternalID: "id-9"}
	b.write(func(tx *sql.Tx) error { return store.SetMemberPassword(tx, 1, "") })
	b.refused(b.browser().login("alice", password), 401, "invalid_credentials")
	// L'annuaire trouve alice par son courriel : le membre local garde son nom.
	d.list["alice@a.fr"] = d.list["alice"]
	v := b.browser()
	v.ip = "198.51.100.1"
	b.refused(v.login("alice@a.fr", password), 401, "invalid_credentials")
}

// TestDirectoryDown : annuaire en panne, les membres locaux entrent, les sessions
// ouvertes continuent, les nouvelles sont refusées avec la raison.
func TestDirectoryDown(t *testing.T) {
	b, d := withDirectory(t)
	w := b.open("carol", "a.fr")
	d.down.Store(true)
	b.now = b.now.Add(time.Hour)
	b.status(w.page("a.fr", "/"), 200)
	b.status(w.page("a.fr", "/"), 200)
	if n := d.lookups.Load(); n != 1 {
		t.Fatal("annuaire en panne interrogé à chaque visite", n)
	}
	b.refused(b.browser().login("carol", password), 401, "directory_unavailable")
	b.refused(b.browser().login("alice", "faux"), 401, "directory_unavailable")
	b.status(b.browser().login("alice", password), 200)
}

// TestDirectoryRecheck : groupes et départ sont suivis pendant la session.
func TestDirectoryRecheck(t *testing.T) {
	b, d := withDirectory(t)
	w := b.open("carol", "a.fr")
	carol := d.list["carol"]
	b.now = b.now.Add(4 * time.Minute)
	b.status(w.page("a.fr", "/"), 200)
	if d.lookups.Load() != 0 {
		t.Fatal("relue trop tôt")
	}
	carol.Groups = []string{"amis"}
	d.list["carol"] = carol
	b.now = b.now.Add(2 * time.Minute) // relue sans faire attendre
	b.status(w.page("a.fr", "/"), 200)
	for i := 0; ; i++ {
		b.now = b.now.Add(2 * time.Second) // au-delà de la mémoire du portail
		if w.page("a.fr", "/").StatusCode == 403 {
			break
		} else if i > 100 {
			t.Fatal("groupe retiré, accès gardé")
		}
		time.Sleep(10 * time.Millisecond)
	}
	carol.Groups = []string{"famille"}
	d.list["carol"] = carol
	b.now = b.now.Add(11 * time.Minute)
	b.status(w.page("a.fr", "/"), 200)
	delete(d.list, "carol")
	b.now = b.now.Add(11 * time.Minute)
	b.status(w.page("a.fr", "/"), 302)
}

// TestDirectoryPasskey : une passkey n'ouvre rien à qui a quitté l'annuaire, ni
// pendant une panne.
func TestDirectoryPasskey(t *testing.T) {
	b, d := withDirectory(t)
	w, key := b.browser(), newDevice()
	b.status(w.login("carol", password), 200)
	w.enroll(key, "Clé")
	b.status(b.browser().loginWith(key), 200)
	b.write(func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE members SET enabled=0 WHERE source='ldap'")
		return err
	})
	b.refused(b.browser().loginWith(key), 401, "passkey_refused")
	b.refused(b.browser().login("carol", password), 401, "invalid_credentials")
	b.write(func(tx *sql.Tx) error { _, err := tx.Exec("UPDATE members SET enabled=1"); return err })
	d.down.Store(true)
	b.refused(b.browser().loginWith(key), 401, "directory_unavailable")
	d.down.Store(false)
	delete(d.list, "carol")
	b.refused(b.browser().loginWith(key), 401, "passkey_refused")
}

// TestDirectoryNameReused : un nouveau venu portant le nom d'un ancien n'hérite de
// rien ; l'ancien retrouve son nom s'il revient.
func TestDirectoryNameReused(t *testing.T) {
	b, d := withDirectory(t)
	w, key := b.browser(), newDevice()
	b.status(w.login("carol", password), 200)
	w.enroll(key, "Clé")
	first := b.find("carol")
	d.list["carol"] = store.Member{Name: "carol", ExternalID: "id-2"}
	v := b.browser()
	b.status(v.login("carol", password), 200)
	if second := b.find("carol"); second.ID == first.ID || second.Passkeys != 0 || len(second.Groups) != 0 {
		t.Fatal(second)
	}
	b.refused(b.browser().loginWith(key), 401, "passkey_refused")
	d.list["caro"] = store.Member{Name: "caro", ExternalID: "id-1"}
	b.status(b.browser().loginWith(key), 200)
	if m := b.find("caro"); m.ID != first.ID {
		t.Fatal(m)
	}
}

// TestDirectoryDeletedMember : supprimé par l'administrateur, un membre ne revient
// que s'il se reconnecte.
func TestDirectoryDeletedMember(t *testing.T) {
	b, _ := withDirectory(t)
	w := b.open("carol", "a.fr")
	m := b.find("carol")
	b.write(func(tx *sql.Tx) error { return store.DeleteMember(tx, m.ID, m.Version) })
	b.status(w.page("a.fr", "/"), 302)
	if _, err := b.p.reread(t.Context(), m); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if list, _ := b.db.ListMembers(t.Context()); len(list) != 1 {
		t.Fatal(list)
	}
}

// TestDirectoryDisabled : annuaire retiré, les sessions de ses membres se ferment.
func TestDirectoryDisabled(t *testing.T) {
	b, _ := withDirectory(t)
	w, local := b.open("carol", "a.fr"), b.open("alice", "a.fr")
	b.write(func(tx *sql.Tx) error { return store.SaveDirectory(tx, &store.Directory{Version: 1}) })
	b.status(w.page("a.fr", "/"), 302)
	b.status(local.page("a.fr", "/"), 200)
}
