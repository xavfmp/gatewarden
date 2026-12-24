// Package version dit quelle version de Gatewarden tourne et où est son code.
package version

// Fixées à la compilation (voir le Dockerfile) :
//
//	-ldflags "-X gatewarden/internal/version.Version=0.1.0"
var (
	Version = "dev"
	// Source est l'adresse du code de cette version, "" si elle est inconnue.
	// L'AGPL (article 13) demande de la proposer aux utilisateurs.
	Source = ""
)
