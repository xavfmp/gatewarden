// Package logs garde les requêtes reçues par les sites, et des statistiques par
// heure, dans une base à part. Ces requêtes sont des données personnelles : rien de
// secret n'y entre, et rien n'y reste plus longtemps que prévu.
//
// Un site ne doit jamais ralentir à cause de son journal. La lecture n'attend donc
// jamais la base : si elle ne suit pas, des détails sont perdus, et comptés.
package logs

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"gatewarden/internal/host"
)

// Request est une requête reçue par un site.
type Request struct {
	ID       int64  `json:"id"`
	At       int64  `json:"at"`   // fin de la requête, en millisecondes Unix
	Site     string `json:"site"` // premier domaine de l'hôte ; vide : nom inconnu
	Host     string `json:"host"` // nom demandé
	IP       string `json:"ip"`
	Country  string `json:"country"` // déduit de l'adresse à la lecture, jamais enregistré ; vide : inconnu
	Method   string `json:"method"`
	Path     string `json:"path"`     // sans les valeurs des paramètres
	Query    string `json:"query"`    // noms des paramètres : « q=…&page=… » ; valeurs comprises en LogValues
	Status   int    `json:"status"`   // 0 : le visiteur est parti avant la réponse
	Duration int64  `json:"duration"` // en millisecondes ; -1 : inconnue, la réponse a été interrompue
	Received int64  `json:"received"` // octets reçus, corps seulement
	Sent     int64  `json:"sent"`     // octets envoyés, corps seulement
	Proto    string `json:"proto"`
	Agent    string `json:"agent"`   // navigateur
	Referer  string `json:"referer"` // page d'origine, sans ses paramètres
	Member   string `json:"member"`  // membre connecté
	Ref      string `json:"ref"`     // référence donnée par le WAF
	Refused  string `json:"refused"` // protection qui a refusé : crowdsec, access ou waf
	Cause    string `json:"cause"`   // pourquoi Caddy a répondu à la place de la cible, voir cause.go
}

// Bornes des textes gardés, en octets.
const (
	maxURI    = 8 << 10 // au-delà, la fin n'est même pas lue : elle peut faire 1 Mio
	maxPath   = 2 << 10
	maxQuery  = 500
	maxValues = 2 << 10 // paramètres, valeurs comprises
	maxName   = 40      // nom d'un paramètre
	maxAgent  = 300
	maxHost   = 253
	maxMember = 100
	maxShort  = 20 // méthode, protocole
	maxRef    = 80
)

// hidden remplace ce qui n'est pas gardé.
const hidden = "…"

// acmePath est le chemin des validations de certificat.
const acmePath = "/.well-known/acme-challenge/"

// loggerMark reconnaît à peu de frais une ligne qui peut être une requête.
var loggerMark = []byte(`"http.log.access.requests"`)

// parse lit une ligne de Caddy. ok est faux si ce n'est pas une requête à compter.
func parse(line []byte) (r Request, level host.LogLevel, ok bool) {
	if !bytes.Contains(line, loggerMark) {
		return r, "", false
	}
	var l struct {
		Logger  string  `json:"logger"`
		TS      float64 `json:"ts"`
		Request struct {
			ClientIP string `json:"client_ip"`
			Proto    string `json:"proto"`
			Method   string `json:"method"`
			Host     string `json:"host"`
			URI      string `json:"uri"`
		} `json:"request"`
		BytesRead int64         `json:"bytes_read"`
		Duration  float64       `json:"duration"` // secondes
		Size      int64         `json:"size"`
		Status    int           `json:"status"`
		Site      string        `json:"gw_site"`
		Log       host.LogLevel `json:"gw_log"`
		Guards    string        `json:"gw_guards"`
		Agent     string        `json:"gw_agent"`
		Referer   string        `json:"gw_referer"`
		Member    string        `json:"gw_member"`
		WAF       string        `json:"gw_waf"`
		Cause     string        `json:"gw_cause"`
		CrowdSec  string        `json:"gw_passed_crowdsec"`
		Access    string        `json:"gw_passed_access"`
		Firewall  string        `json:"gw_passed_waf"`
	}
	if json.Unmarshal(line, &l) != nil || l.Logger != "http.log.access.requests" {
		return r, "", false
	}
	// Caddy répond lui-même aux validations de certificat, avant tout site.
	if l.Site == "" && strings.HasPrefix(l.Request.URI, acmePath) {
		return r, "", false
	}
	if level = l.Log; level == "" {
		level = host.LogFull // nom inconnu
	}
	r = Request{
		At: int64(l.TS * 1000), Site: l.Site, Status: l.Status, Duration: int64(l.Duration * 1000),
		Received: l.BytesRead, Sent: l.Size,
	}
	if l.Duration == 0 { // Caddy ne la mesure pas quand la réponse est interrompue
		r.Duration = -1
	}
	if l.Guards != "" && r.Status >= 300 {
		passed := map[string]string{"crowdsec": l.CrowdSec, "access": l.Access, "waf": l.Firewall}
		for guard := range strings.SplitSeq(l.Guards, ",") {
			if passed[guard] == "" {
				r.Refused = guard
				break
			}
		}
	}
	if r.Refused == "waf" && r.Status == 507 {
		r.Refused = "" // disque presque plein : le pare-feu n'a rien reproché à la requête
	}
	if r.Refused == "" {
		r.Cause = causeOf(l.Cause, r.Status)
	}
	if !level.Detailed() {
		return r, level, true // le reste ne servirait à rien
	}
	name := strings.ToLower(l.Request.Host)
	if i := strings.LastIndexByte(name, ':'); i >= 0 && !strings.HasSuffix(name, "]") {
		name = name[:i]
	}
	r.Host = clean(name, maxHost)
	r.IP = address(l.Request.ClientIP)
	r.Method, r.Proto = clean(l.Request.Method, maxShort), clean(l.Request.Proto, maxShort)
	if level == host.LogValues && !reserved(l.Request.URI) {
		r.Path, r.Query = splitURI(l.Request.URI)
	} else {
		r.Path, r.Query = cleanURI(l.Request.URI)
	}
	r.Agent, r.Referer = clean(l.Agent, maxAgent), cleanReferer(l.Referer)
	r.Member, r.Ref = clean(l.Member, maxMember), clean(l.WAF, maxRef)
	return r, level, true
}

// address renvoie l'adresse ip sous sa forme habituelle, ou "".
func address(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	return a.Unmap().WithZone("").String()
}

// MaskIP efface la fin de l'adresse : il reste un réseau /24 en IPv4, /48 en IPv6.
func MaskIP(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, _ := a.WithZone("").Prefix(bits)
	return p.Addr().String()
}

var (
	// Un paramètre commence après « ? », ou après « ; » et « # » que certains sites
	// acceptent, écrits tels quels ou encodés, même plusieurs fois.
	queryRE = regexp.MustCompile(`[?;#]|%(?:25)*(?:3[fFbB]|23)`)
	// equalRE sépare un nom de sa valeur.
	equalRE = regexp.MustCompile(`=|%(?:25)*3[dD]`)
	// nameRE accepte un nom de paramètre. Tout autre texte est caché : ce peut être
	// un jeton placé là sans nom.
	nameRE = regexp.MustCompile(`^[A-Za-z0-9_.$:\[\]-]+$`)
	// onlyEqualRE reconnaît une fin de base64, sans rien d'autre.
	onlyEqualRE = regexp.MustCompile(`^(?:=|%(?:25)*3[dD])*$`)
)

// reserved dit si uri peut être une adresse du portail, qui porte des jetons de
// connexion. Une écriture détournée (« %2e », « // ») suffit pour le supposer.
func reserved(uri string) bool {
	path, _, _ := strings.Cut(uri, "?")
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	return !strings.HasPrefix(uri, "/") || strings.Contains(strings.ToLower(path), strings.Trim(host.PortalPath, "/"))
}

// splitURI sépare le chemin et les paramètres de uri sans rien cacher, pour un site
// réglé ainsi.
func splitURI(uri string) (path, query string) {
	path, query, _ = strings.Cut(uri, "?")
	return clean(path, maxPath), clean(query, maxValues)
}

// cleanURI sépare le chemin et les noms des paramètres de uri. Aucune valeur n'est
// gardée : ce peut être un jeton ou un mot de passe.
func cleanURI(uri string) (path, query string) {
	if len(uri) > maxURI {
		if uri = uri[:maxURI]; !strings.HasPrefix(uri, "/") {
			return hidden, "" // coupé, un mot de passe ne se reconnaît plus
		}
	}
	// Forme absolue (« http://nom:mot de passe@hôte/chemin »), ou un hôte seul.
	if !strings.HasPrefix(uri, "/") {
		if _, rest, found := strings.Cut(uri, "://"); found {
			if i := strings.IndexAny(rest, "/?#"); i >= 0 {
				uri = rest[i:]
			} else {
				uri = "/"
			}
		} else if i := strings.LastIndexByte(uri, '@'); i >= 0 {
			uri = uri[i+1:]
		}
	}
	path = uri
	if loc := queryRE.FindStringIndex(uri); loc != nil {
		path, query = uri[:loc[0]], cleanQuery(uri[loc[1]:])
	}
	return clean(cleanPath(path), maxPath), query
}

// cleanPath cache tout ce qui suit un signe égal : une valeur peut contenir « / ».
func cleanPath(path string) string {
	if loc := equalRE.FindStringIndex(path); loc != nil {
		return path[:loc[0]] + "=" + hidden
	}
	return path
}

// partSeparators séparent deux paramètres. Leur forme encodée, ou « / », peut être au
// milieu d'une valeur : ce qui suit n'est pas un nom, et reste caché avec elle.
const partSeparators = "&;?#"

// cleanQuery ne garde que les noms des paramètres.
func cleanQuery(query string) string {
	var out strings.Builder
	for query != "" {
		part := query
		if i := strings.IndexAny(query, partSeparators); i >= 0 {
			part, query = query[:i], query[i+1:]
		} else {
			query = ""
		}
		if part == "" {
			continue
		}
		shown := hidden
		// Un nom sans valeur (« ?dG9rZW4= ») est peut-être la valeur elle-même.
		if loc := equalRE.FindStringIndex(part); loc != nil && loc[0] <= maxName && nameRE.MatchString(part[:loc[0]]) &&
			!onlyEqualRE.MatchString(part[loc[1]:]) {
			shown = part[:loc[0]] + "=" + hidden
		}
		if out.Len()+len(shown) > maxQuery {
			break
		}
		if out.Len() > 0 {
			out.WriteByte('&')
		}
		out.WriteString(shown)
	}
	return out.String()
}

// cleanReferer réduit la page d'origine à son site et à son chemin.
func cleanReferer(referer string) string {
	if referer == "" || len(referer) > maxURI {
		return ""
	}
	u, err := url.Parse(referer)
	if err != nil || u.Host == "" {
		return ""
	}
	path, _ := cleanURI(u.EscapedPath())
	return clean(u.Scheme+"://"+u.Host+path, maxPath)
}

// clean rend s affichable et le limite à n octets : ni caractère de contrôle, ni
// caractère invisible, ni inversion du sens d'écriture.
func clean(s string, n int) string {
	if len(s) > n {
		cut := n
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + hidden
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) || r == ' ' {
			return r
		}
		return utf8.RuneError
	}, s)
}
