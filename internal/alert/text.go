package alert

import (
	"fmt"
	"strings"
	"time"
	"unicode"
)

// maxBody borne le texte d'un message, en octets : au-delà de 4 Kio, ntfy en ferait une
// pièce jointe.
const maxBody = 3500

// phrases sont les textes des messages dans une langue. Un verbe %s reçoit le nom du
// site ou du connecteur ; un verbe %d, un nombre.
type phrases struct {
	broken, solved map[string]string // par sorte, ou « sorte:détail »
	details        map[string]string // précisions
	prefix         string            // début du titre
	still          string
	problems       [2]string // un, plusieurs
	fixed          [2]string
	newTitle       string
	againTitle     string
	solvedTitle    string
	since, between string
	unstable, more string
	date           string
	test           [2]string // titre et texte d'un essai
}

// languages contient toutes les traductions.
var languages = map[string]phrases{
	"fr": {
		broken: map[string]string{
			Connector:                 "le connecteur « %s » ne répond plus",
			Target:                    "%s ne répond plus",
			Certificate:               "%s : certificat à vérifier",
			Certificate + ":expired":  "%s : certificat expiré",
			Certificate + ":expiring": "%s : certificat bientôt expiré",
			Certificate + ":failed":   "%s : certificat impossible à obtenir",
			Errors:                    "%s : %d erreurs en 10 minutes",
			WAF:                       "%s : %d requêtes bloquées en 10 minutes",
			Config:                    "configuration refusée par Caddy",
			CrowdSec:                  "CrowdSec ne répond plus",
			CrowdSec + ":bad_key":     "CrowdSec refuse la clé",
			Disk:                      "disque presque plein",
			Backup:                    "aucune sauvegarde vers %s depuis plus de 30 heures",
		},
		solved: map[string]string{
			Connector:   "le connecteur « %s » répond de nouveau",
			Target:      "%s répond de nouveau",
			Certificate: "%s : certificat valide",
			Errors:      "%s : plus d'erreurs en nombre",
			WAF:         "%s : fin de la vague de blocages",
			Config:      "configuration acceptée",
			CrowdSec:    "CrowdSec répond de nouveau",
			Disk:        "assez de place sur le disque",
			Backup:      "sauvegarde faite vers %s",
		},
		details: map[string]string{"refused": "connexion refusée", "timeout": "aucune réponse", "name": "nom introuvable",
			"unreachable": "machine injoignable", "not_allowed": "refusé par le connecteur",
			"backup_auth": "accès refusé", "backup_missing": "dossier introuvable", "backup_full": "plus de place", "backup_readonly": "lecture seule",
			"backup_unmounted": "dossier non monté", "backup_unreachable": "serveur injoignable", "backup_timeout": "aucune réponse",
			"backup_certificate": "certificat du serveur non valide", "backup_clock": "horloge de la machine fausse", "backup_region": "région fausse",
			"backup_host_key": "la clé du serveur a changé", "backup_rejected": "refus du serveur", "backup_size": "copie incomplète",
			"backup_oversize": "sauvegarde trop grosse", "backup_crowded": "dossier trop rempli", "internal": "échec sur la machine, voir les journaux"},
		prefix: "Gatewarden : ", still: "toujours en cours : ",
		problems: [2]string{"1 problème", "%d problèmes"}, fixed: [2]string{"1 réglé", "%d réglés"},
		newTitle: "Nouveau :", againTitle: "Toujours en cours :", solvedTitle: "Réglé :",
		since: ", depuis le %s", between: " (du %s au %s)",
		unstable: " (instable : pas d'autre message avant une heure de calme)", more: "… et %d autres", date: "02/01 à 15:04",
		test: [2]string{"Gatewarden : essai", "Les alertes de Gatewarden arrivent bien ici."},
	},
	"en": {
		broken: map[string]string{
			Connector:                 "connector “%s” is not responding",
			Target:                    "%s is not responding",
			Certificate:               "%s: certificate needs attention",
			Certificate + ":expired":  "%s: certificate expired",
			Certificate + ":expiring": "%s: certificate expiring soon",
			Certificate + ":failed":   "%s: certificate could not be obtained",
			Errors:                    "%s: %d errors in 10 minutes",
			WAF:                       "%s: %d requests blocked in 10 minutes",
			Config:                    "configuration rejected by Caddy",
			CrowdSec:                  "CrowdSec is not responding",
			CrowdSec + ":bad_key":     "CrowdSec rejects the key",
			Disk:                      "disk almost full",
			Backup:                    "no backup to %s for more than 30 hours",
		},
		solved: map[string]string{
			Connector:   "connector “%s” is responding again",
			Target:      "%s is responding again",
			Certificate: "%s: certificate valid",
			Errors:      "%s: errors are back to normal",
			WAF:         "%s: the wave of blocked requests is over",
			Config:      "configuration accepted",
			CrowdSec:    "CrowdSec is responding again",
			Disk:        "enough disk space again",
			Backup:      "backup to %s done",
		},
		details: map[string]string{"refused": "connection refused", "timeout": "no answer", "name": "unknown name",
			"unreachable": "host unreachable", "not_allowed": "refused by the connector",
			"backup_auth": "access denied", "backup_missing": "folder not found", "backup_full": "no space left", "backup_readonly": "read-only",
			"backup_unmounted": "folder not mounted", "backup_unreachable": "server unreachable", "backup_timeout": "no answer",
			"backup_certificate": "invalid server certificate", "backup_clock": "wrong clock on this machine", "backup_region": "wrong region",
			"backup_host_key": "the server key has changed", "backup_rejected": "refused by the server", "backup_size": "incomplete copy",
			"backup_oversize": "backup too large", "backup_crowded": "too many files in the folder", "internal": "failure on this machine, see the logs"},
		prefix: "Gatewarden: ", still: "still ongoing: ",
		problems: [2]string{"1 problem", "%d problems"}, fixed: [2]string{"1 solved", "%d solved"},
		newTitle: "New:", againTitle: "Still ongoing:", solvedTitle: "Solved:",
		since: ", since %s", between: " (from %s to %s)",
		unstable: " (unstable: no further message until it has been quiet for an hour)", more: "… and %d more", date: "2 Jan 15:04",
		test: [2]string{"Gatewarden: test", "Gatewarden alerts do arrive here."},
	},
}

// speak renvoie les textes de lang, l'anglais par défaut.
func speak(lang string) phrases {
	if p, ok := languages[lang]; ok {
		return p
	}
	return languages["en"]
}

// sentence dit en une phrase ce qui arrive, ou ce qui est réglé.
func (p phrases) sentence(a Alert) string {
	from := p.broken
	if !a.Ended.IsZero() {
		from = p.solved
	}
	format, ok := from[a.Kind+":"+a.Detail]
	if !ok {
		format = from[a.Kind]
	}
	var args []any
	if strings.Contains(format, "%s") {
		args = append(args, plain(a.Subject))
	}
	if strings.Contains(format, "%d") {
		args = append(args, a.Count)
	}
	return fmt.Sprintf(format, args...)
}

// line est la phrase, avec sa cause et ses heures.
func (p phrases) line(a Alert, loc *time.Location) string {
	s := p.sentence(a)
	if !a.Ended.IsZero() {
		return s + fmt.Sprintf(p.between, inZone(a.Since, loc, p.date), inZone(a.Ended, loc, p.date))
	}
	if detail := p.details[a.Detail]; detail != "" {
		s += " (" + detail + ")"
	}
	s += fmt.Sprintf(p.since, inZone(a.Since, loc, p.date))
	if a.Unstable {
		s += p.unstable
	}
	return s
}

// plain retire de s ce qui sortirait de sa ligne : un nom ne doit pas pouvoir ajouter un
// en-tête à un e-mail, ni retourner le texte.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

// counted accorde forms avec n.
func counted(forms [2]string, n int) string {
	if n == 1 {
		return forms[0]
	}
	return fmt.Sprintf(forms[1], n)
}

// Text écrit le message dans la langue lang, à l'heure de loc. Le titre tient sur une ligne.
func (m *Message) Text(lang string, loc *time.Location) (title, body string) {
	p := speak(lang)
	solved := make([]Alert, len(m.Solved))
	for i, a := range m.Solved {
		if a.Ended.IsZero() {
			a.Ended = a.Since
		}
		solved[i] = a
	}
	switch broken := len(m.New) + len(m.Again); {
	case broken+len(solved) == 1 && len(solved) == 1:
		title = p.sentence(solved[0])
	case broken+len(solved) == 1 && len(m.Again) == 1:
		title = p.still + p.sentence(m.Again[0])
	case broken+len(solved) == 1:
		title = p.sentence(m.New[0])
	default:
		var parts []string
		if broken > 0 {
			parts = append(parts, counted(p.problems, broken))
		}
		if len(solved) > 0 {
			parts = append(parts, counted(p.fixed, len(solved)))
		}
		title = strings.Join(parts, ", ")
	}

	var out strings.Builder
	left := len(m.all())
	for _, part := range []struct {
		title string
		list  []Alert
	}{{p.newTitle, m.New}, {p.againTitle, m.Again}, {p.solvedTitle, solved}} {
		if len(part.list) == 0 {
			continue
		}
		heading := part.title + "\n"
		for _, a := range part.list {
			line := heading + "- " + p.line(a, loc) + "\n"
			if out.Len()+len(line) > maxBody-50 { // il faut la place de le dire
				fmt.Fprintf(&out, p.more, left)
				return p.prefix + title, out.String()
			}
			out.WriteString(line)
			heading = ""
			left--
		}
	}
	return p.prefix + title, strings.TrimSuffix(out.String(), "\n")
}
