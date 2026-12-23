package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// Erreurs des comptes DNS.
var (
	ErrNameTaken = errors.New("nom déjà utilisé")
	ErrDNSInUse  = errors.New("compte DNS utilisé par un hôte")
	ErrNoAccount = errors.New("compte DNS inconnu")
)

// DNSAccount est un compte chez un fournisseur DNS. Settings contient les
// secrets : il ne doit jamais sortir tel quel par l'API.
type DNSAccount struct {
	ID       int64
	Name     string
	Provider string
	Settings map[string]string
}

// ListDNSAccounts renvoie les comptes, du plus ancien au plus récent.
func (s *Store) ListDNSAccounts(ctx context.Context) ([]DNSAccount, error) {
	return queryAccounts(ctx, s.db)
}

// DNSAccountsIn est ListDNSAccounts à l'intérieur d'une transaction.
func DNSAccountsIn(ctx context.Context, tx *sql.Tx) ([]DNSAccount, error) {
	return queryAccounts(ctx, tx)
}

// queryAccounts lit les comptes.
func queryAccounts(ctx context.Context, q querier) ([]DNSAccount, error) {
	rows, err := q.QueryContext(ctx, "SELECT id, name, provider, settings FROM dns_accounts ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DNSAccount{}
	for rows.Next() {
		var a DNSAccount
		var settings string
		if err := rows.Scan(&a.ID, &a.Name, &a.Provider, &settings); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(settings), &a.Settings); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SaveDNSAccount crée le compte (ID nul) ou le remplace. Renvoie ErrNameTaken
// ou ErrNotFound.
func SaveDNSAccount(tx *sql.Tx, a *DNSAccount) error {
	var taken int
	if err := tx.QueryRow("SELECT count(*) FROM dns_accounts WHERE name=? AND id<>?", a.Name, a.ID).Scan(&taken); err != nil {
		return err
	}
	if taken > 0 {
		return ErrNameTaken
	}
	settings, err := json.Marshal(a.Settings)
	if err != nil {
		return err
	}
	if a.ID == 0 {
		res, err := tx.Exec("INSERT INTO dns_accounts (name, provider, settings) VALUES (?,?,?)", a.Name, a.Provider, string(settings))
		if err != nil {
			return err
		}
		a.ID, err = res.LastInsertId()
		return err
	}
	res, err := tx.Exec("UPDATE dns_accounts SET name=?, provider=?, settings=? WHERE id=?", a.Name, a.Provider, string(settings), a.ID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmpErr(err, ErrNotFound)
	}
	return nil
}

// DeleteDNSAccount supprime un compte qu'aucun hôte n'utilise.
func DeleteDNSAccount(tx *sql.Tx, id int64) error {
	var used int
	if err := tx.QueryRow("SELECT count(*) FROM hosts WHERE dns_account_id=?", id).Scan(&used); err != nil {
		return err
	}
	if used > 0 {
		return ErrDNSInUse
	}
	res, err := tx.Exec("DELETE FROM dns_accounts WHERE id=?", id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmpErr(err, ErrNotFound)
	}
	return nil
}

// cmpErr renvoie err s'il y en a une, sinon fallback.
func cmpErr(err, fallback error) error {
	if err != nil {
		return err
	}
	return fallback
}

// checkAccount vérifie que le compte désigné par un hôte existe.
func checkAccount(tx *sql.Tx, id *int64) error {
	if id == nil {
		return nil
	}
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM dns_accounts WHERE id=?", *id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrNoAccount
	}
	return nil
}
