package settings

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
)

// maxStreamPorts borne la plage : Docker crée une règle, et souvent un processus,
// par port publié.
const maxStreamPorts = 100

// PortRange est une plage de ports, bornes comprises. La valeur nulle est vide.
type PortRange struct {
	First int `json:"first"`
	Last  int `json:"last"`
}

// Open dit si la plage contient au moins un port.
func (r PortRange) Open() bool { return r.First > 0 }

// Contains dit si port est dans la plage.
func (r PortRange) Contains(port int) bool { return r.Open() && port >= r.First && port <= r.Last }

// portRangeRE accepte « 5000 » ou « 5000-5019 ».
var portRangeRE = regexp.MustCompile(`^(\d{1,5})(?:-(\d{1,5}))?$`)

// parsePortRange lit une plage de ports de streams. reserved sont les ports que
// Gatewarden utilise déjà : Caddy accepterait de les partager sans rien dire.
func parsePortRange(s string, reserved ...int) (PortRange, error) {
	if s == "" {
		return PortRange{}, nil
	}
	m := portRangeRE.FindStringSubmatch(s)
	if m == nil {
		return PortRange{}, fmt.Errorf("plage attendue, par exemple 20000-20019, reçu %q", s)
	}
	first, _ := strconv.Atoi(m[1]) // des chiffres, vérifiés ci-dessus
	last := first
	if m[2] != "" {
		last, _ = strconv.Atoi(m[2])
	}
	r := PortRange{First: first, Last: last}
	if first < 1 || last > 65535 || last < first {
		return PortRange{}, fmt.Errorf("plage non valide : %q", s)
	}
	if last-first >= maxStreamPorts {
		return PortRange{}, fmt.Errorf("%d ports au plus, reçu %q", maxStreamPorts, s)
	}
	for _, p := range reserved {
		if r.Contains(p) {
			return PortRange{}, fmt.Errorf("le port %d est utilisé par Gatewarden", p)
		}
	}
	return r, nil
}

// AdminPort est le port d'écoute de l'interface, ou 0 s'il est illisible (le
// démarrage échouera alors à l'écoute).
func (s Settings) AdminPort() int {
	_, port, err := net.SplitHostPort(s.AdminAddr)
	if err != nil {
		return 0
	}
	n, err := net.LookupPort("tcp", port)
	if err != nil {
		return 0
	}
	return n
}
