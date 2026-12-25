// Commande update : traduit le fichier de DB-IP, compressé, reçu sur l'entrée standard
// vers la forme livrée, sur la sortie standard. Voir scripts/countries.sh.
package main

import (
	"compress/gzip"
	"log"
	"os"

	"gatewarden/internal/geoip"
)

func main() {
	in, err := gzip.NewReader(os.Stdin)
	if err != nil {
		log.Fatal(err)
	}
	if err := geoip.Build(in, os.Stdout); err != nil {
		log.Fatal(err)
	}
}
