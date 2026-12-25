package host

// LogLevel dit ce que Gatewarden garde des requêtes reçues par un hôte.
type LogLevel string

// Niveaux de journalisation.
const (
	LogValues LogLevel = "values" // comme LogFull, avec les valeurs des paramètres d'adresse
	LogFull   LogLevel = "full"   // chaque requête, et les statistiques
	LogStats  LogLevel = "stats"  // les statistiques seulement, sans adresse de visiteur
	LogOff    LogLevel = "off"    // rien : Caddy n'écrit même pas la ligne
)

// valid dit si l est un niveau connu.
func (l LogLevel) valid() bool { return l.Detailed() || l == LogStats || l == LogOff }

// Detailed dit si chaque requête est gardée.
func (l LogLevel) Detailed() bool { return l == LogFull || l == LogValues }
