package logs

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"modernc.org/sqlite"

	"gatewarden/internal/geoip"
	"gatewarden/internal/store"
	"gatewarden/internal/waf"
)

const (
	// PageSize est le nombre de requêtes d'une page.
	PageSize = 100
	// maxSearches est le nombre de recherches menées à la fois : elles partagent le
	// disque et les processeurs avec les sites.
	maxSearches = 2
	// searchBudget borne une recherche ; elle rend alors ce qu'elle a trouvé. Attendre
	// son tour a la même limite.
	searchBudget = 3 * time.Second
	// Une recherche avance par fenêtres de numéros, de plus en plus larges.
	firstWindow, maxWindow = 2_000, 50_000
	// clockSlack est l'écart toléré entre l'ordre des numéros et celui des dates : une
	// horloge remise à l'heure peut reculer un peu.
	clockSlack = 5 * time.Minute
)

// ErrBusy : trop de recherches à la fois.
var ErrBusy = errors.New("trop de recherches en cours")

// Filter choisit des requêtes. Un champ vide ne filtre pas.
type Filter struct {
	Site     *string      // premier domaine ; "" : noms inconnus ; nil : tous
	IP       netip.Prefix // une adresse, ou un réseau
	Country  string       // code à deux lettres, ou NoCountry
	Member   string
	Status   int // code exact
	Class    int // 4 : tous les codes 4xx
	Method   string
	Refused  string // crowdsec, access, waf, ou any
	Slower   int64  // plus de tant de millisecondes, WebSocket exclus comme dans les statistiques
	Text     string // cherché tel quel dans le chemin, le nom, le navigateur et la provenance, ou référence du WAF
	Masked   bool   // les adresses sont abrégées : une adresse vaut aussi pour son réseau
	From, To int64  // millisecondes Unix, To exclu
	Before   int64  // seulement les numéros plus petits : page suivante
	Live     bool   // seulement les numéros plus grands qu'After, les plus récents
	After    int64
}

// Page est le résultat d'une recherche, la plus récente d'abord.
type Page struct {
	Requests []Request `json:"requests"`
	Next     int64     `json:"next"`    // valeur de Before pour la suite ; 0 : il n'y a plus rien
	Last     int64     `json:"last"`    // plus grand numéro lu, pour suivre en direct
	Skipped  bool      `json:"skipped"` // en direct : tout n'a pas été renvoyé
}

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("gw_ip_in", 2, ipIn)
	sqlite.MustRegisterDeterministicScalarFunction("gw_country", 1, countryOf)
}

// ipIn dit à SQLite si l'adresse args[0] est dans le réseau args[1].
func ipIn(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
	ip, _ := args[0].(string)
	network, _ := args[1].(string)
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return int64(0), nil
	}
	p, err := netip.ParsePrefix(network)
	if err != nil || !p.Contains(a) {
		return int64(0), nil
	}
	return int64(1), nil
}

// countryOf donne à SQLite le pays de l'adresse args[0].
func countryOf(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
	ip, _ := args[0].(string)
	return geoip.Country(ip), nil
}

// NoCountry, comme pays, désigne les adresses qui n'en ont pas : réseau local, inconnues.
const NoCountry = "none"

// AllSites, comme site, désigne tous les sites, sans les noms inconnus.
const AllSites = "*"

// valueRE reconnaît la valeur d'un paramètre, dans un texte cherché.
var valueRE = regexp.MustCompile(`=[^&]*`)

// like prépare text pour LIKE : ses caractères spéciaux sont cherchés tels quels.
func like(text string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(text) + "%"
}

// where traduit f en condition SQL, sans les numéros.
func (f Filter) where() (string, []any) {
	conditions, args := []string{"1"}, []any{}
	add := func(condition string, values ...any) {
		conditions, args = append(conditions, condition), append(args, values...)
	}
	if f.Site != nil && *f.Site == AllSites {
		add("site <> ''")
	} else if f.Site != nil {
		add("site = ?", *f.Site)
	}
	if f.IP.IsValid() {
		if f.IP.IsSingleIP() && f.Masked {
			add("ip IN (?, ?)", f.IP.Addr().String(), MaskIP(f.IP.Addr().String()))
		} else if f.IP.IsSingleIP() {
			add("ip = ?", f.IP.Addr().String())
		} else {
			add("gw_ip_in(ip, ?)", f.IP.Masked().String())
		}
	}
	if f.Country == NoCountry {
		add("gw_country(ip) = ''")
	} else if f.Country != "" {
		add("gw_country(ip) = ?", f.Country)
	}
	if f.Member != "" {
		add("member = ? COLLATE NOCASE", f.Member)
	}
	if f.Status != 0 {
		add("status = ?", f.Status)
	}
	if f.Class != 0 {
		add("status BETWEEN ? AND ?", f.Class*100, f.Class*100+99)
	}
	if f.Method != "" {
		add("method = ?", f.Method)
	}
	switch f.Refused {
	case "":
	case "any":
		add("refused <> ''")
	default:
		add("refused = ?", f.Refused)
	}
	if f.Slower != 0 {
		add("duration > ? AND status NOT BETWEEN 100 AND 199", f.Slower)
	}
	if f.Text != "" {
		text := like(f.Text)
		// Les valeurs ne sont gardées que sur demande : « /page?id=5 » cherche aussi
		// « /page?id=… ».
		shown := valueRE.ReplaceAllString(f.Text, "="+hidden)
		// Un chemin accentué est enregistré tel que le navigateur l'encode.
		encoded := shown
		if i := strings.IndexAny(shown, "?="); i < 0 {
			encoded = (&url.URL{Path: shown}).EscapedPath()
		} else {
			encoded = (&url.URL{Path: shown[:i]}).EscapedPath() + shown[i:]
		}
		const address = `(path || iif(query = '', '', '?' || query))`
		add(`(`+address+` LIKE ? ESCAPE '\' OR `+address+` LIKE ? ESCAPE '\' OR `+address+` LIKE ? ESCAPE '\' OR host LIKE ? ESCAPE '\' OR agent LIKE ? ESCAPE '\' OR referer LIKE ? ESCAPE '\' OR ref = ?)`,
			text, like(shown), like(encoded), text, text, text, f.Text)
	}
	// Le signe + écarte l'index des dates : la recherche suit les numéros.
	if f.From != 0 {
		add("+at >= ?", f.From)
	}
	if f.To != 0 {
		add("+at < ?", f.To)
	}
	return strings.Join(conditions, " AND "), args
}

// acquire attend le droit de chercher ; release le rend.
func (l *Service) acquire(ctx context.Context) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	timer := time.NewTimer(searchBudget)
	defer timer.Stop()
	select {
	case l.searches <- struct{}{}:
		return func() { <-l.searches }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, ErrBusy
	}
}

// firstID renvoie le premier numéro à partir de la date at, ou last+1.
func firstID(ctx context.Context, db *sql.DB, at time.Time, last int64) (int64, error) {
	var id int64
	err := db.QueryRowContext(ctx, "SELECT id FROM requests WHERE at >= ? ORDER BY at, id LIMIT 1", at.UnixMilli()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return last + 1, nil
	}
	return id, err
}

// lastID renvoie le plus grand numéro donné, même effacé.
func lastID(ctx context.Context, db *sql.DB) (id int64, err error) {
	err = db.QueryRowContext(ctx, "SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'requests'), 0)").Scan(&id)
	return id, err
}

// Search renvoie les requêtes choisies par f. Une recherche trop longue rend ce
// qu'elle a trouvé, et Next pour continuer plus loin.
func (l *Service) Search(ctx context.Context, f Filter) (Page, error) {
	page := Page{Requests: []Request{}}
	release, err := l.acquire(ctx)
	if err != nil {
		return page, err
	}
	defer release()
	db := l.store.conn()
	if page.Last, err = lastID(ctx, db); err != nil {
		l.checkRead(db, err)
		return page, err
	}
	// high est exclu, low est compris.
	high, low := page.Last+1, int64(1)
	if err := db.QueryRowContext(ctx, "SELECT coalesce(min(id), ?) FROM requests", high).Scan(&low); err != nil {
		l.checkRead(db, err)
		return page, err
	}
	if f.Live {
		low = max(low, f.After+1)
	}
	if f.Before != 0 {
		high = min(high, f.Before)
	}
	if f.From != 0 {
		id, err := firstID(ctx, db, time.UnixMilli(f.From).Add(-clockSlack), page.Last)
		if err != nil {
			return page, err
		}
		low = max(low, id)
	}
	if f.To != 0 {
		id, err := firstID(ctx, db, time.UnixMilli(f.To).Add(clockSlack), page.Last)
		if err != nil {
			return page, err
		}
		high = min(high, id)
	}
	where, args := f.where()
	query := "SELECT " + requestColumns + " FROM requests WHERE id >= ? AND id < ? AND " + where + " ORDER BY id DESC LIMIT ?"
	deadline := time.Now().Add(l.budget)
	for window := int64(firstWindow); high > low; window = min(2*window, maxWindow) {
		from := max(low, high-window)
		limit := PageSize - len(page.Requests)
		rows, err := db.QueryContext(ctx, query, append(append([]any{from, high}, args...), limit)...)
		if err != nil {
			l.checkRead(db, err)
			return page, err
		}
		found := 0
		for rows.Next() {
			var r Request
			if err := r.scan(rows); err != nil {
				rows.Close()
				return page, err
			}
			page.Requests = append(page.Requests, r)
			found++
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			l.checkRead(db, err)
			return page, err
		}
		if found == limit {
			high = page.Requests[len(page.Requests)-1].ID
			break
		}
		high = from
		if time.Now().After(deadline) {
			break
		}
	}
	if high > low {
		page.Next = high
	}
	if f.Live {
		page.Skipped, page.Next = page.Next != 0, 0
	}
	return page, nil
}

// checkRead remplace la base db si une lecture la montre abîmée.
func (l *Service) checkRead(db *sql.DB, err error) {
	if store.DamagedError(err) {
		l.failed(db, err)
	}
}

// Detail est une requête et les règles du pare-feu qui l'ont reconnue.
type Detail struct {
	Request
	Rules []waf.Rule `json:"rules"`
}

// Get renvoie la requête id, ou store.ErrNotFound.
func (l *Service) Get(ctx context.Context, id int64) (out Detail, err error) {
	db := l.store.conn()
	err = out.scan(db.QueryRowContext(ctx, "SELECT "+requestColumns+" FROM requests WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return out, store.ErrNotFound
	} else if err != nil {
		l.checkRead(db, err)
		return out, err
	}
	out.Rules = []waf.Rule{}
	var rules string
	err = db.QueryRowContext(ctx, "SELECT rules FROM waf_events WHERE ref = ? AND ref <> ''", out.Ref).Scan(&rules)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	} else if err != nil {
		return out, err
	}
	return out, json.Unmarshal([]byte(rules), &out.Rules)
}
