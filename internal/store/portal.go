package store

import "database/sql"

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

// CreateMemberSession ouvre la session s, supprime les sessions terminées et
// renvoie son identifiant.
func CreateMemberSession(tx *sql.Tx, s MemberSession) (int64, error) {
	if _, err := tx.Exec("DELETE FROM member_sessions WHERE expires_at <= ?1 OR (idle > 0 AND last_seen + idle <= ?1)", s.CreatedAt); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`INSERT INTO member_sessions (token_hash, member_id, passkey, created_at, last_seen, idle, expires_at, agent)
		VALUES (?,?,?,?,?,?,?,?)`, s.TokenHash, s.MemberID, s.Passkey, s.CreatedAt, s.CreatedAt, s.Idle, s.ExpiresAt, s.Agent)
	if err != nil {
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
