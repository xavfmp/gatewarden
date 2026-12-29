package host

import (
	"slices"
)

// WAFMode dit ce que le pare-feu applicatif fait d'une requête suspecte.
type WAFMode string

// Modes du pare-feu applicatif d'un hôte.
const (
	WAFOff     WAFMode = "off"     // absent de la configuration
	WAFObserve WAFMode = "observe" // signale sans refuser
	WAFBlock   WAFMode = "block"   // refuse
)

// Bornes des réglages.
const (
	maxBodyMiB    = 16   // l'analyse coûte environ 0,35 s par Mio
	maxFileMiB    = 1024 // plafond de Coraza ; ces envois passent par le disque
	maxExclusions = 100
	// Règles qui cherchent une attaque dans la requête. En dehors, elles préparent
	// l'analyse ou prennent la décision : en écarter une désarmerait tout le WAF.
	firstRule, lastRule = 911100, 944999
)

// Security rassemble les réglages de sécurité d'un proxy. Deux hôtes réglés de la même
// façon, chemins mis à part, partagent un WAF.
type Security struct {
	WAF           WAFMode  `json:"waf"`
	WAFBodyMiB    int      `json:"wafBodyMib"`    // corps le plus gros, hors fichiers
	WAFFileMiB    int      `json:"wafFileMib"`    // requête la plus grosse, fichiers compris
	WAFMethods    bool     `json:"wafMethods"`    // autorise PUT, PATCH et DELETE
	WAFBinary     bool     `json:"wafBinary"`     // autorise fichiers bruts, images, vidéos et sons, sans les analyser
	WAFExclusions []int    `json:"wafExclusions"` // règles écartées, par numéro
	WAFPaths      []string `json:"wafPaths"`      // chemins qui ne passent pas par le pare-feu
	CrowdSec      bool     `json:"crowdsec"`      // refuse les adresses bannies
	CrowdSecPaths []string `json:"crowdsecPaths"` // chemins dont CrowdSec ne voit pas les requêtes
}

// DefaultSecurity renvoie les réglages d'un hôte neuf : rien n'est activé.
func DefaultSecurity() Security {
	return Security{WAF: WAFOff, WAFBodyMiB: 1, WAFFileMiB: 100, WAFExclusions: []int{}, WAFPaths: []string{}, CrowdSecPaths: []string{}}
}

// CanExclude dit si la règle id peut être écartée pour un site.
func CanExclude(id int) bool { return id >= firstRule && id <= lastRule }

// normalize complète ce qui n'est pas saisi, trie les exceptions et retire les
// doublons.
func (s *Security) normalize() {
	def := DefaultSecurity()
	if s.WAF == "" {
		s.WAF = def.WAF
	}
	if s.WAFBodyMiB == 0 {
		s.WAFBodyMiB = def.WAFBodyMiB
	}
	if s.WAFFileMiB == 0 {
		s.WAFFileMiB = def.WAFFileMiB
	}
	// Une copie : la liste peut être partagée avec l'hôte d'origine.
	s.WAFExclusions = append([]int{}, s.WAFExclusions...)
	slices.Sort(s.WAFExclusions)
	s.WAFExclusions = slices.Compact(s.WAFExclusions)
	s.WAFPaths, s.CrowdSecPaths = cleanList(s.WAFPaths), cleanList(s.CrowdSecPaths)
}

// validate signale par add les réglages refusés.
func (s Security) validate(add func(field, code string)) {
	if s.WAF != WAFOff && s.WAF != WAFObserve && s.WAF != WAFBlock {
		add("waf", "invalid")
	}
	if s.WAFBodyMiB < 1 || s.WAFBodyMiB > maxBodyMiB {
		add("wafBodyMib", "invalid_size")
	} else if s.WAFFileMiB < s.WAFBodyMiB || s.WAFFileMiB > maxFileMiB {
		add("wafFileMib", "invalid_size")
	}
	if len(s.WAFExclusions) > maxExclusions {
		add("wafExclusions", "too_many")
	} else if slices.ContainsFunc(s.WAFExclusions, func(id int) bool { return !CanExclude(id) }) {
		add("wafExclusions", "invalid_rule")
	}
	validatePaths("wafPaths", s.WAFPaths, add)
	validatePaths("crowdsecPaths", s.CrowdSecPaths, add)
}
