package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"gatewarden/internal/auth"
	"gatewarden/internal/host"
)

// Provenance d'un membre.
const (
	MemberLocal = "local" // géré dans Gatewarden
	MemberLDAP  = "ldap"  // connu par un annuaire
)

// MaxGroups borne les groupes d'un membre.
const MaxGroups = 200

// memberNameRE accepte un nom de connexion ; il part dans un en-tête HTTP.
var memberNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Member est une personne qui peut ouvrir les sites réservés. Elle n'a aucun droit
// sur l'administration.
type Member struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"` // identifiant de connexion, en minuscules
	DisplayName string   `json:"displayName"`
	Email       string   `json:"email"` // facultatif
	Groups      []string `json:"groups"`
	Source      string   `json:"source"`
	ExternalID  string   `json:"-"` // identifiant stable dans l'annuaire
	Enabled     bool     `json:"enabled"`
	HasPassword bool     `json:"hasPassword"` // lecture seule, comme les suivants
	Passkeys    int      `json:"passkeys"`    // valables avec le portail actuel
	LastLogin   int64    `json:"lastLogin"`   // secondes Unix, 0 : jamais
	CheckedAt   int64    `json:"-"`           // dernière relecture dans l'annuaire
	Version     int      `json:"version"`
}

// Normalize met la saisie sous sa forme canonique.
func (m *Member) Normalize() {
	m.Name = strings.ToLower(strings.TrimSpace(m.Name))
	m.DisplayName = cmp.Or(strings.TrimSpace(m.DisplayName), m.Name)
	m.Email = strings.TrimSpace(m.Email)
	m.Source = cmp.Or(m.Source, MemberLocal)
	groups := []string{}
	for _, g := range m.Groups {
		groups = append(groups, strings.TrimSpace(g))
	}
	slices.Sort(groups)
	m.Groups = slices.Compact(groups)
}

// Validate renvoie les saisies refusées. Le membre doit avoir été normalisé.
func (m Member) Validate() []host.FieldError {
	var errs []host.FieldError
	if !memberNameRE.MatchString(m.Name) {
		errs = append(errs, host.FieldError{Field: "name", Code: "invalid_name"})
	}
	if m.DisplayName != "" && !headerText(m.DisplayName) {
		errs = append(errs, host.FieldError{Field: "displayName", Code: "invalid"})
	}
	if m.Email != "" {
		if a, err := mail.ParseAddress(m.Email); err != nil || a.Address != m.Email || !headerText(m.Email) {
			errs = append(errs, host.FieldError{Field: "email", Code: "invalid_email"})
		}
	}
	if len(m.Groups) > MaxGroups || slices.ContainsFunc(m.Groups, func(g string) bool { return !host.ValidGroup(g) }) {
		errs = append(errs, host.FieldError{Field: "groups", Code: "invalid_group"})
	}
	return errs
}

// headerText dit si s peut partir dans un en-tête HTTP.
func headerText(s string) bool {
	return utf8.ValidString(s) && len(s) <= 200 && !strings.ContainsFunc(s, unicode.IsControl)
}

// ListMembers renvoie les membres, par nom.
func (s *Store) ListMembers(ctx context.Context) ([]Member, error) {
	return queryMembers(ctx, s.db, "ORDER BY m.name")
}

// MemberIn renvoie le membre id, ou ErrNotFound, dans une transaction.
func MemberIn(ctx context.Context, tx *sql.Tx, id int64) (Member, error) {
	return oneMember(queryMembers(ctx, tx, "WHERE m.id = ?", id))
}

// oneMember renvoie le seul membre de list, ou ErrNotFound.
func oneMember(list []Member, err error) (Member, error) {
	if err == nil && len(list) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return Member{}, err
	}
	return list[0], nil
}

// queryMembers lit les membres choisis par where. Seules comptent les passkeys
// enregistrées avec le nom actuel du portail : les autres ne fonctionnent plus.
func queryMembers(ctx context.Context, q querier, where string, args ...any) ([]Member, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT m.id, m.name, m.display_name, m.email, m.groups, m.source, m.external_id, m.enabled,
		       m.password_hash <> '', m.last_login, m.checked_at, m.version,
		       (SELECT count(*) FROM member_passkeys p WHERE p.member_id = m.id AND p.rp_id =
		           (SELECT d.domain FROM hosts h JOIN host_domains d ON d.host_id = h.id WHERE h.kind = 'portal'))
		FROM members m `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Member{}
	for rows.Next() {
		var m Member
		var groups string
		if err := rows.Scan(&m.ID, &m.Name, &m.DisplayName, &m.Email, &groups, &m.Source, &m.ExternalID, &m.Enabled,
			&m.HasPassword, &m.LastLogin, &m.CheckedAt, &m.Version, &m.Passkeys); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(groups), &m.Groups); err != nil {
			return nil, fmt.Errorf("membre %d, groupes : %w", m.ID, err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// nameTaken traduit le refus d'un nom déjà pris.
func nameTaken(err error) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed: members.name") {
		return ErrNameTaken
	}
	return err
}

// CreateMember enregistre m et remplit son ID et sa version.
func CreateMember(tx *sql.Tx, m *Member) error {
	res, err := tx.Exec(`INSERT INTO members (name, display_name, email, groups, source, external_id, handle, enabled)
		VALUES (?,?,?,?,?,?,?,?)`,
		m.Name, m.DisplayName, m.Email, listJSON(m.Groups), m.Source, m.ExternalID, auth.NewToken(), m.Enabled)
	if err != nil {
		return nameTaken(err)
	}
	m.Version = 1
	m.ID, err = res.LastInsertId()
	return err
}

// UpdateMember remplace le membre m.ID si m.Version est la version enregistrée.
// Désactivé, ses sessions sont fermées.
func UpdateMember(tx *sql.Tx, m *Member) error {
	res, err := tx.Exec(`UPDATE members SET name=?, display_name=?, email=?, groups=?, enabled=?, version=version+1
		WHERE id=? AND version=?`, m.Name, m.DisplayName, m.Email, listJSON(m.Groups), m.Enabled, m.ID, m.Version)
	if err != nil {
		return nameTaken(err)
	}
	if err := versioned(tx, res, "members", m.ID); err != nil {
		return err
	}
	m.Version++
	if !m.Enabled {
		return CloseMemberSessions(tx, m.ID, 0)
	}
	return nil
}

// DeleteMember supprime le membre id, si version est la version courante, et le
// retire des règles d'accès. Sessions, passkeys et invitation partent avec lui.
// Une règle qui n'admettait que lui n'admet plus personne.
func DeleteMember(tx *sql.Tx, id int64, version int) error {
	res, err := tx.Exec("DELETE FROM members WHERE id=? AND version=?", id, version)
	if err != nil {
		return err
	}
	if err := versioned(tx, res, "members", id); err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE hosts SET access_members =
		(SELECT json_group_array(value) FROM json_each(hosts.access_members) WHERE value <> ?1)
		WHERE EXISTS (SELECT 1 FROM json_each(hosts.access_members) WHERE value = ?1)`, id)
	return err
}
