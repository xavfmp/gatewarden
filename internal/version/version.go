// Package version dit quelle version de Gatewarden tourne et où est son code.
package version

import "strings"

// Fixées à la compilation (voir le Dockerfile) :
//
//	-ldflags "-X gatewarden/internal/version.Version=0.1.0"
var (
	Version = "dev"
	// Source est l'adresse du code de cette version, "" si elle est inconnue.
	// L'AGPL (article 13) demande de la proposer aux utilisateurs.
	Source = ""
)

// connectorImage est publiée avec celle de Gatewarden, sous le même numéro.
const connectorImage = "ghcr.io/xavfmp/gatewarden-connector"

// Minor renvoie « 0.5 » pour « 0.5.1 ». Deux programmes au même numéro mineur vont
// ensemble : seules des corrections les séparent.
func Minor(v string) string {
	if parts := strings.SplitN(v, ".", 3); len(parts) == 3 {
		return parts[0] + "." + parts[1]
	}
	return v
}

// ConnectorImage renvoie l'image du connecteur qui va avec cette version.
func ConnectorImage() string { return connectorImage + ":" + Minor(Version) }
