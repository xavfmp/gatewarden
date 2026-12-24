package host

// LogLevel dit ce que Gatewarden garde des requêtes reçues par un hôte.
type LogLevel string

// Niveaux de journalisation.
const (
	LogFull  LogLevel = "full"  // chaque requête, et les statistiques
	LogStats LogLevel = "stats" // les statistiques seulement, sans adresse de visiteur
	LogOff   LogLevel = "off"   // rien : Caddy n'écrit même pas la ligne
)

// valid dit si l est un niveau connu.
func (l LogLevel) valid() bool { return l == LogFull || l == LogStats || l == LogOff }
