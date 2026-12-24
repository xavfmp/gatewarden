package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// MemberSession est une connexion ouverte sur le portail.
type MemberSession struct {
	ID        int64
	TokenHash string // empreinte du cookie du portail
	MemberID  int64
	Passkey   bool // ouverte avec une passkey
	CreatedAt int64
	LastSeen  int64
	Idle      int64 // secondes sans visite permises ; 0 : pas de limite
	ExpiresAt int64
	Agent     string // navigateur annoncé
}

// PortalSettings sont les durées des sessions du portail, en secondes.
type PortalSettings struct {
	Idle     int64 `json:"idle"`     // sans visite
	Lifetime int64 `json:"lifetime"` // au plus
	Remember int64 `json:"remember"` // avec « Rester connecté »
	Version  int   `json:"version"`
}

// PortalSettings renvoie les réglages du portail.
func (s *Store) PortalSettings(ctx context.Context) (out PortalSettings, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT idle, lifetime, remember, version FROM portal_settings").
		Scan(&out.Idle, &out.Lifetime, &out.Remember, &out.Version)
	return out, err
}

// sessionValid est la condition d'une session encore ouverte à l'instant ?1.
const sessionValid = "s.expires_at > ?1 AND (s.idle = 0 OR s.last_seen + s.idle > ?1)"

// CreateMemberSession ouvre la session s, supprime les sessions terminées et
// renvoie son identifiant.
func CreateMemberSession(tx *sql.Tx, s MemberSession) (int64, error) {
	if _, err := tx.Exec("DELETE FROM member_sessions AS s WHERE NOT ("+sessionValid+")", s.CreatedAt); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`INSERT INTO member_sessions (token_hash, member_id, passkey, created_at, last_seen, idle, expires_at, agent)
		VALUES (?,?,?,?,?,?,?,?)`, s.TokenHash, s.MemberID, s.Passkey, s.CreatedAt, s.CreatedAt, s.Idle, s.ExpiresAt, s.Agent)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec("UPDATE members SET last_login=? WHERE id=?", s.CreatedAt, s.MemberID); err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// CloseMemberSessions ferme les sessions du membre, sur le portail et sur tous les
// sites, sauf la session keep (0 : toutes).
func CloseMemberSessions(tx *sql.Tx, memberID, keep int64) error {
	_, err := tx.Exec("DELETE FROM member_sessions WHERE member_id=? AND id<>?", memberID, keep)
	return err
}

// CloseMemberSession ferme la session id, sur le portail et sur tous les sites.
func (s *Store) CloseMemberSession(ctx context.Context, id int64) error {
	defer s.generation.Add(1)
	_, err := s.db.ExecContext(ctx, "DELETE FROM member_sessions WHERE id=?", id)
	return err
}

// PortalSession renvoie la session ouverte à now par le cookie du portail, et son
// membre s'il est actif ; sinon ErrNotFound.
func (s *Store) PortalSession(ctx context.Context, tokenHash string, now time.Time) (MemberSession, Member, error) {
	return s.memberSession(ctx, "s.token_hash = ?2", now.Unix(), tokenHash)
}

// SiteSession est PortalSession pour le cookie du site hostID.
func (s *Store) SiteSession(ctx context.Context, tokenHash string, hostID int64, now time.Time) (MemberSession, Member, error) {
	return s.memberSession(ctx, "s.id = (SELECT session_id FROM member_sites WHERE token_hash = ?2 AND host_id = ?3)", now.Unix(), tokenHash, hostID)
}

// memberSession renvoie la session ouverte choisie par where, et son membre.
func (s *Store) memberSession(ctx context.Context, where string, args ...any) (MemberSession, Member, error) {
	var out MemberSession
	err := s.db.QueryRowContext(ctx, `SELECT s.id, s.token_hash, s.member_id, s.passkey, s.created_at, s.last_seen, s.idle, s.expires_at, s.agent
		FROM member_sessions s WHERE `+where+" AND "+sessionValid, args...).
		Scan(&out.ID, &out.TokenHash, &out.MemberID, &out.Passkey, &out.CreatedAt, &out.LastSeen, &out.Idle, &out.ExpiresAt, &out.Agent)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	if err != nil {
		return MemberSession{}, Member{}, err
	}
	m, err := oneMember(queryMembers(ctx, s.db, "WHERE m.id = ? AND m.enabled", out.MemberID))
	return out, m, err
}

// TouchMemberSession note une visite à now.
func (s *Store) TouchMemberSession(ctx context.Context, id int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE member_sessions SET last_seen=? WHERE id=?", now.Unix(), id)
	return err
}

// maxSiteTokens borne les cookies d'une même session sur un même site : un par nom
// de l'hôte, et ceux que le navigateur a perdus.
const maxSiteTokens = 20

// OpenSite donne à la session, si elle est encore ouverte à now, un cookie pour le
// site hostID ; sinon ErrNotFound.
func OpenSite(tx *sql.Tx, tokenHash string, sessionID, hostID int64, now time.Time) error {
	res, err := tx.Exec(`INSERT INTO member_sites (token_hash, session_id, host_id)
		SELECT ?2, s.id, h.id FROM member_sessions s, hosts h WHERE s.id = ?3 AND h.id = ?4 AND `+sessionValid,
		now.Unix(), tokenHash, sessionID, hostID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmpErr(err, ErrNotFound)
	}
	_, err = tx.Exec(`DELETE FROM member_sites WHERE session_id=?1 AND host_id=?2 AND rowid NOT IN
		(SELECT rowid FROM member_sites WHERE session_id=?1 AND host_id=?2 ORDER BY rowid DESC LIMIT ?3)`,
		sessionID, hostID, maxSiteTokens)
	return err
}

// MemberCredentials renvoie le membre name et l'empreinte de son mot de passe, vide
// s'il n'en a pas, ou ErrNotFound.
func (s *Store) MemberCredentials(ctx context.Context, name string) (Member, string, error) {
	m, err := oneMember(queryMembers(ctx, s.db, "WHERE m.name = ?", name))
	if err != nil {
		return m, "", err
	}
	var hash string
	err = s.db.QueryRowContext(ctx, "SELECT password_hash FROM members WHERE id=?", m.ID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return m, hash, err
}

// MemberUnchanged vérifie, dans la transaction qui va s'y fier, que le membre est
// toujours actif et que son empreinte est celle qui vient d'être vérifiée.
func MemberUnchanged(tx *sql.Tx, id int64, hash string) error {
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM members WHERE id=? AND enabled AND password_hash=?", id, hash).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrPasswordChanged
	}
	return nil
}

// SetMemberPassword remplace l'empreinte du mot de passe du membre.
func SetMemberPassword(tx *sql.Tx, id int64, hash string) error {
	res, err := tx.Exec("UPDATE members SET password_hash=? WHERE id=?", hash, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmpErr(err, ErrNotFound)
	}
	return nil
}

// CloseSessionToken ferme la session dont le cookie du portail a cette empreinte.
func CloseSessionToken(tx *sql.Tx, tokenHash string) error {
	_, err := tx.Exec("DELETE FROM member_sessions WHERE token_hash=?", tokenHash)
	return err
}
