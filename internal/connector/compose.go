package connector

import (
	"fmt"
	"strings"
)

// composeTexts sont les commentaires du fichier de composeFile, par langue. %s est le
// nom du connecteur, puis l'adresse de Gatewarden.
var composeTexts = map[string]struct{ head, allow, host, network string }{
	"fr": {
		head: `# Connecteur Gatewarden « %s ». Sur la machine distante :
#   1. enregistrez ce fichier sous le nom docker-compose.yml, dans un dossier vide ;
#   2. lancez : docker compose up -d
# Il appelle %s et n'ouvre aucun port ici.
# Il contient un secret : qui possède le jeton prend la place de ce connecteur.`,
		allow:   `Par défaut, tout ce que ce conteneur peut joindre. Pour le limiter :`,
		host:    `Permet de publier un service de cette machine : host.docker.internal:<port>.`,
		network: `Pour publier des conteneurs voisins par leur nom, indiquez leur réseau Docker (docker network ls) et retirez les # :`,
	},
	"en": {
		head: `# Gatewarden connector "%s". On the remote machine:
#   1. save this file as docker-compose.yml, in an empty folder;
#   2. run: docker compose up -d
# It calls %s and opens no port here.
# It holds a secret: whoever has the token takes the place of this connector.`,
		allow:   `By default, anything this container can reach. To restrict it:`,
		host:    `Lets you publish a service of this machine: host.docker.internal:<port>.`,
		network: `To publish neighbouring containers by name, give their Docker network (docker network ls) and remove the #:`,
	},
}

// Compose renvoie le docker-compose.yml à lancer sur la machine distante, commenté dans
// la langue lang (« fr », sinon anglais).
func Compose(c Connector, t Token, image, lang string) string {
	text, ok := composeTexts[lang]
	if !ok {
		text = composeTexts["en"]
	}
	var b strings.Builder
	// Un nom restauré d'une sauvegarde n'a pas été vérifié.
	name := strings.Map(func(r rune) rune {
		if hidden(r) {
			return ' '
		}
		return r
	}, c.Name)
	fmt.Fprintf(&b, text.head, name, t.Endpoint)
	fmt.Fprintf(&b, `
services:
  connector:
    image: %s
    restart: unless-stopped
    environment:
      GATEWARDEN_TOKEN: %s
      # %s
      # GATEWARDEN_ALLOW: "jellyfin:8096, 192.168.1.10:*"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    read_only: true
    extra_hosts:
      # %s
      - "host.docker.internal:host-gateway"

# %s
#    networks: [default, services]
#
#networks:
#  services:
#    name: jellyfin_default
#    external: true
`, image, t.Encode(), text.allow, text.host, text.network)
	return b.String()
}
