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

// CloseAllMemberSessions ferme les sessions de tous les membres.
func CloseAllMemberSessions(tx *sql.Tx) error {
	_, err := tx.Exec("DELETE FROM member_sessions")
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
	return oneRow(tx, "UPDATE members SET password_hash=? WHERE id=?", hash, id)
}

// CloseSessionToken ferme la session dont le cookie du portail a cette empreinte.
func CloseSessionToken(tx *sql.Tx, tokenHash string) error {
	_, err := tx.Exec("DELETE FROM member_sessions WHERE token_hash=?", tokenHash)
	return err
}

// SavePortalSettings remplace les réglages si p.Version est la version enregistrée.
func SavePortalSettings(tx *sql.Tx, p PortalSettings) error {
	res, err := tx.Exec("UPDATE portal_settings SET idle=?, lifetime=?, remember=?, version=version+1 WHERE version=?",
		p.Idle, p.Lifetime, p.Remember, p.Version)
	if err != nil {
		return err
	}
	return versioned(tx, res, "portal_settings", 1)
}

// SetInvite donne au membre une nouvelle invitation ; la précédente ne vaut plus.
func SetInvite(tx *sql.Tx, memberID int64, tokenHash string, expires time.Time) error {
	_, err := tx.Exec("INSERT OR REPLACE INTO member_invites (member_id, token_hash, expires_at) VALUES (?,?,?)",
		memberID, tokenHash, expires.Unix())
	return err
}

// invited choisit le membre actif dont l'invitation ?1 vaut encore à ?2.
const invited = "WHERE m.enabled AND m.id = (SELECT member_id FROM member_invites WHERE token_hash = ?1 AND expires_at > ?2)"

// InvitedMember renvoie le membre à qui l'invitation est destinée, ou ErrNotFound.
func (s *Store) InvitedMember(ctx context.Context, tokenHash string, now time.Time) (Member, error) {
	return oneMember(queryMembers(ctx, s.db, invited, tokenHash, now.Unix()))
}

// UseInvite consomme l'invitation et renvoie son membre, ou ErrNotFound.
func UseInvite(ctx context.Context, tx *sql.Tx, tokenHash string, now time.Time) (Member, error) {
	m, err := oneMember(queryMembers(ctx, tx, invited, tokenHash, now.Unix()))
	if err != nil {
		return m, err
	}
	_, err = tx.Exec("DELETE FROM member_invites WHERE token_hash=?", tokenHash)
	return m, err
}

// Passkey est une clé d'accès enregistrée par un membre.
type Passkey struct {
	ID           int64  `json:"id"`
	MemberID     int64  `json:"-"`
	CredentialID string `json:"-"` // en base64url
	RPID         string `json:"-"` // nom du portail pour lequel elle vaut
	Name         string `json:"name"`
	Data         string `json:"-"` // clé publique et état, en JSON
	CreatedAt    int64  `json:"createdAt"`
	LastUsed     int64  `json:"lastUsed"` // 0 : jamais
}

// AddPasskey enregistre k.
func AddPasskey(tx *sql.Tx, k Passkey) error {
	_, err := tx.Exec("INSERT INTO member_passkeys (member_id, credential_id, rp_id, name, data, created_at) VALUES (?,?,?,?,?,?)",
		k.MemberID, k.CredentialID, k.RPID, k.Name, k.Data, k.CreatedAt)
	return err
}

// Passkeys renvoie les passkeys du membre valables pour le portail rpID, par
// ancienneté.
func (s *Store) Passkeys(ctx context.Context, memberID int64, rpID string) ([]Passkey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, member_id, credential_id, rp_id, name, data, created_at, last_used
		FROM member_passkeys WHERE member_id=? AND rp_id=? ORDER BY id`, memberID, rpID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Passkey{}
	for rows.Next() {
		var k Passkey
		if err := rows.Scan(&k.ID, &k.MemberID, &k.CredentialID, &k.RPID, &k.Name, &k.Data, &k.CreatedAt, &k.LastUsed); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// DeletePasskey retire la passkey id du membre, et ferme ses sessions sauf keep
// (0 : toutes) : l'une d'elles a pu être ouverte avec elle.
func DeletePasskey(tx *sql.Tx, memberID, id, keep int64) error {
	if err := oneRow(tx, "DELETE FROM member_passkeys WHERE id=? AND member_id=?", id, memberID); err != nil {
		return err
	}
	return CloseMemberSessions(tx, memberID, keep)
}

// ListMemberSessions renvoie les sessions du membre ouvertes à now, la dernière
// utilisée d'abord.
func (s *Store) ListMemberSessions(ctx context.Context, memberID int64, now time.Time) ([]MemberSession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT s.id, s.created_at, s.last_seen, s.agent FROM member_sessions s
		WHERE s.member_id = ?2 AND `+sessionValid+" ORDER BY s.last_seen DESC, s.id DESC", now.Unix(), memberID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MemberSession
	for rows.Next() {
		var m MemberSession
		if err := rows.Scan(&m.ID, &m.CreatedAt, &m.LastSeen, &m.Agent); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SessionOpen vérifie, dans la transaction qui va s'y fier, que la session id n'a
// pas été fermée ; sinon ErrNotFound.
func SessionOpen(tx *sql.Tx, id int64) error {
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM member_sessions WHERE id=?", id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// CountPasskeys compte les passkeys du membre pour le portail rpID.
func CountPasskeys(tx *sql.Tx, memberID int64, rpID string) (n int, err error) {
	err = tx.QueryRow("SELECT count(*) FROM member_passkeys WHERE member_id=? AND rp_id=?", memberID, rpID).Scan(&n)
	return n, err
}

// oneRow exécute une écriture qui doit toucher une ligne ; sinon ErrNotFound.
func oneRow(tx *sql.Tx, query string, args ...any) error {
	res, err := tx.Exec(query, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmpErr(err, ErrNotFound)
	}
	return nil
}

// UsePasskey note une connexion par la passkey credentialID et son nouvel état, si
// elle existe encore et que son membre est actif ; sinon ErrNotFound.
func UsePasskey(tx *sql.Tx, memberID int64, credentialID, data string, now time.Time) error {
	return oneRow(tx, `UPDATE member_passkeys SET data=?, last_used=? WHERE credential_id=? AND member_id=?
		AND EXISTS (SELECT 1 FROM members m WHERE m.id = member_id AND m.enabled)`, data, now.Unix(), credentialID, memberID)
}

// RenamePasskey change le nom de la passkey id du membre.
func RenamePasskey(tx *sql.Tx, memberID, id int64, name string) error {
	return oneRow(tx, "UPDATE member_passkeys SET name=? WHERE id=? AND member_id=?", name, id, memberID)
}

// MemberHandle renvoie l'identifiant aléatoire que les passkeys donnent au membre :
// un appareil ne garde ni son nom ni son numéro d'ici.
func (s *Store) MemberHandle(ctx context.Context, id int64) (handle string, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT handle FROM members WHERE id=?", id).Scan(&handle)
	return handle, err
}

// MemberByHandle renvoie le membre à qui appartient cet identifiant, ou ErrNotFound.
func (s *Store) MemberByHandle(ctx context.Context, handle string) (Member, error) {
	return oneMember(queryMembers(ctx, s.db, "WHERE m.handle = ?", handle))
}
