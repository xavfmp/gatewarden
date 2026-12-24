package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Directory règle l'annuaire LDAP, facultatif. Dans les filtres, %s est remplacé
// par ce qui est cherché, échappé.
type Directory struct {
	Enabled     bool   `json:"enabled"`
	URL         string `json:"url"`         // ldap://hôte:port ou ldaps://hôte:port
	StartTLS    bool   `json:"startTls"`    // chiffre une connexion ldap://
	CA          string `json:"ca"`          // autorité du serveur, en PEM ; vide : celles du système
	BindDN      string `json:"bindDn"`      // compte de lecture ; vide : anonyme
	Password    string `json:"-"`           // de ce compte ; ne ressort jamais de l'API
	Base        string `json:"base"`        // où chercher
	Filter      string `json:"filter"`      // trouve une personne par son nom de connexion
	AttrID      string `json:"attrId"`      // identifiant stable
	AttrName    string `json:"attrName"`    // nom de connexion
	AttrDisplay string `json:"attrDisplay"` // nom affiché
	AttrMail    string `json:"attrMail"`
	AttrGroups  string `json:"attrGroups"`  // groupes, portés par la personne
	GroupFilter string `json:"groupFilter"` // sinon : trouve les groupes par le DN de la personne
	Version     int    `json:"version"`
}

// Directory renvoie les réglages de l'annuaire, mot de passe compris.
func (s *Store) Directory(ctx context.Context) (Directory, error) {
	return directory(ctx, s.db)
}

// DirectoryIn est Directory dans une transaction.
func DirectoryIn(ctx context.Context, tx *sql.Tx) (Directory, error) { return directory(ctx, tx) }

// directory lit les réglages avec q.
func directory(ctx context.Context, q querier) (Directory, error) {
	var d Directory
	rows, err := q.QueryContext(ctx, "SELECT config, password, version FROM ldap_settings")
	if err != nil {
		return d, err
	}
	defer rows.Close()
	var config, password string
	var version int
	if !rows.Next() {
		return d, errors.Join(rows.Err(), errors.New("réglages de l'annuaire absents"))
	}
	if err := rows.Scan(&config, &password, &version); err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(config), &d); err != nil {
		return d, err
	}
	d.Password, d.Version = password, version
	return d, rows.Err()
}

// SaveDirectory remplace les réglages si d.Version est la version enregistrée.
// Sans annuaire, les sessions de ses membres sont fermées : plus rien ne dirait
// s'ils en font encore partie.
func SaveDirectory(tx *sql.Tx, d *Directory) error {
	config, err := json.Marshal(d)
	if err != nil {
		return err
	}
	res, err := tx.Exec("UPDATE ldap_settings SET config=?, password=?, version=version+1 WHERE version=?", config, d.Password, d.Version)
	if err != nil {
		return err
	}
	if err := versioned(tx, res, "ldap_settings", 1); err != nil {
		return err
	}
	d.Version++
	if d.Enabled {
		return nil
	}
	_, err = tx.Exec("DELETE FROM member_sessions WHERE member_id IN (SELECT id FROM members WHERE source=?)", MemberLDAP)
	return err
}

// SaveDirectoryMember enregistre la personne m, telle que l'annuaire la décrit à
// now, et la renvoie. Elle est reconnue à m.ExternalID, jamais à son nom : qui
// reçoit le nom d'un ancien n'hérite ni de ses passkeys ni de ses accès.
//
// Un membre local garde son nom : ErrNameTaken pour une nouvelle personne, et une
// personne connue conserve l'ancien.
func SaveDirectoryMember(ctx context.Context, tx *sql.Tx, m Member, now time.Time) (Member, error) {
	m.Source, m.Enabled = MemberLDAP, true
	known, err := oneMember(queryMembers(ctx, tx, "WHERE m.source = ? AND m.external_id = ?", MemberLDAP, m.ExternalID))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return m, err
	}
	other, err := oneMember(queryMembers(ctx, tx, "WHERE m.name = ? AND m.id <> ?", m.Name, known.ID))
	switch {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		return m, err
	case other.Source != MemberLDAP && known.ID == 0:
		return m, ErrNameTaken
	case other.Source != MemberLDAP:
		m.Name = known.Name
	default:
		// L'annuaire a donné ce nom à quelqu'un d'autre. L'ancien le cède, et aura
		// le sien à sa prochaine relecture.
		suffix := fmt.Sprintf("-%d", other.ID)
		if _, err := tx.Exec("UPDATE members SET name=? WHERE id=?", other.Name[:min(len(other.Name), 64-len(suffix))]+suffix, other.ID); err != nil {
			return m, err
		}
	}
	m.ID = known.ID
	if m.ID == 0 {
		if err := CreateMember(tx, &m); err != nil {
			return m, err
		}
	}
	// enabled et version ne changent pas : ils sont à l'administrateur.
	if _, err := tx.Exec("UPDATE members SET name=?, display_name=?, email=?, groups=?, checked_at=? WHERE id=?",
		m.Name, m.DisplayName, m.Email, listJSON(m.Groups), now.Unix(), m.ID); err != nil {
		return m, err
	}
	return MemberIn(ctx, tx, m.ID)
}
