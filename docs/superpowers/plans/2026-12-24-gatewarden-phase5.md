# Gatewarden phase 5 : services distants par WireGuard — plan d'implémentation

> **Exécution :** superpowers:executing-plans, tâche par tâche, tests d'abord ; une relecture indépendante de la branche à la fin.

**Goal:** publier un service qui se trouve ailleurs (autre maison, serveur loué, réseau sans adresse publique) en lançant là-bas un seul conteneur, sans y ouvrir de port.

**Architecture:** un petit conteneur, le **connecteur**, tourne près des services distants et appelle Gatewarden en WireGuard. Les deux bouts tiennent le tunnel en mémoire (`wireguard-go` et la pile réseau de gVisor) : ni interface réseau, ni droit particulier. Pour chaque cible distante, Gatewarden ouvre une socket Unix à Caddy ; il relaie la connexion dans le tunnel et dit au connecteur quelle cible joindre. Le connecteur la joint comme n'importe quel programme de son réseau.

**Tech Stack:** ajoute `golang.zx2c4.com/wireguard` (MIT) et `gvisor.dev/gvisor` (Apache 2.0), compatibles avec l'AGPL-3.0. Une seconde image, `ghcr.io/xavfmp/gatewarden-connector`.

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md` (phase 5). La spec renvoie le détail à ce plan : « Choix de ce plan » en tient lieu de design. Usage et conteneur client demandés par l'auteur le 2026-12-24, « un peu à la façon Pangolin ».

## Global Constraints

- Docker pour tout ; x86_64 et ARM64 ; AGPL-3.0.
- Tout documenté, dans le code aussi. Interface FR et EN, aucun texte en dur ; utilisable au clavier et à 375 px.
- Commits sans mention d'assistant ; rien n'est poussé ni publié sans l'accord de l'auteur.
- Une migration livrée ne change plus : ce lot ajoute `0009`.
- **Aucun droit de plus pour Gatewarden** : ni `NET_ADMIN`, ni `/dev/net/tun`, ni module du noyau.
- **Le connecteur n'expose aucun port** et tourne sans privilège : utilisateur non root, `cap_drop: ALL`, `no-new-privileges`, système de fichiers en lecture seule, aucun volume, pas d'accès à la socket de Docker.
- **Sans connecteur, rien ne change** : même configuration de Caddy qu'en 0.4.0, aucun port UDP ouvert. Un connecteur en panne ne touche que ses sites.
- **Un tunnel ne donne accès à rien côté Gatewarden** : ni administration, ni portail, ni autre connecteur, ni réseau local.
- Un jeton n'apparaît ni dans les journaux, ni dans le journal des changements, ni dans une réponse de l'API, sauf à sa création, une fois.

## Choix de ce plan (à contester)

1. **Un connecteur sert à atteindre des cibles distantes.** Ce n'est pas un VPN pour téléphones ou ordinateurs.
2. **C'est le connecteur qui appelle.** Il lui suffit de pouvoir sortir en UDP. Gatewarden doit être joignable sur un port UDP, `51820`, ouvert par un fichier Compose de plus, comme les streams.
3. **Une cible se désigne vue du connecteur** : `jellyfin:8096` (nom de conteneur), `192.168.1.10:80` ou `host.docker.internal:3000` (la machine qui l'héberge). C'est lui qui résout le nom. Deux maisons peuvent donc avoir les mêmes adresses : rien à déclarer, rien qui se recouvre.
4. **Un seul réglage là-bas : le jeton.** Il contient l'adresse de Gatewarden et les clés. L'interface donne un `docker-compose.yml` complet, à coller tel quel. Le jeton est montré une fois et n'est pas gardé ; perdu, il se renouvelle et l'ancien cesse de marcher.
5. **Par défaut, le connecteur joint tout ce que son réseau lui permet**, comme chez Pangolin. Conséquence à dire clairement : qui prend le contrôle de Gatewarden atteint ces réseaux. La variable `GATEWARDEN_ALLOW` (`jellyfin:8096,192.168.1.10:*`), posée là-bas, limite les cibles ; Gatewarden ne peut pas la contourner.
6. **Les deux bouts sont à nous** : pas de connexion d'un WireGuard ordinaire (routeur, box). Le chiffrement reste celui de WireGuard, sans modification.
7. **Streams TCP et UDP compris** : un serveur de jeu distant est un cas courant.
8. **Clé partagée en plus, toujours** : elle protège les échanges enregistrés aujourd'hui contre un futur ordinateur quantique, comme ML-KEM pour les sites.
9. **Image à part, d'environ 8 Mo**, plutôt que celle de Gatewarden avec Caddy et l'interface. Même dépôt, même numéro de version, publiée en même temps. Un connecteur plus ancien continue de marcher ; l'interface signale la mise à jour à faire.
10. Version prévue : `v0.5.0`.

## Faits vérifiés (essais du 2026-12-24, 8 cœurs, tout sur la même machine)

Connecteur d'essai : image `scratch` de 8,4 Mo, utilisateur 65534, `--cap-drop ALL`, lecture seule, aucun port publié. Gatewarden : `--cap-drop ALL --cap-add NET_BIND_SERVICE`. Cible sur un réseau Docker que Gatewarden ne voit pas, jointe par son nom. 32 connexions, réponse minuscule.

| | Direct | Par le connecteur |
|---|---|---|
| Requêtes/s | 39 700 | 15 700 |
| p50 / p99 | 0,7 / 2,8 ms | 1,9 / 4,5 ms |
| Recevoir, une connexion | 1 339 Mio/s | 136 Mio/s |
| Envoyer, une connexion | 2 259 Mio/s | 128 Mio/s |

- 128 Mio/s font environ 1 Gbit/s : la ligne Internet limitera d'abord, le plus souvent. Mémoire du connecteur après la charge : 88 Mio.
- Le connecteur peut dire pourquoi une cible ne répond pas (`connection refused`) : on distingue une cible arrêtée d'un tunnel coupé.
- **Coupure mal vue par défaut :** tunnel coupé, une connexion déjà ouverte reste muette plus de 20 s. Avec un délai TCP de 8 s et des sondes, Caddy répond 502 après 21 s (il essaie plusieurs vieilles connexions), puis en 5 s. Il faut donc fermer toutes les connexions d'un connecteur dès que l'une expire. `netstack.Net` ne donne pas accès à ces réglages : Gatewarden garde sa propre version de ce fichier (licence MIT).
- Le tunnel revient seul après une coupure et après un redémarrage du bout distant.
- **HTTPS vers la cible :** à travers une socket Unix, Caddy annonce le nom `/tmp/tls.sock` et, sans `Host` explicite, répond 502. Il faut fixer `server_name` à la cible ; `Host` l'est déjà par Gatewarden.
- Streams : TCP par socket Unix et UDP par un port local relayé fonctionnent avec `caddy-l4`.
- Depuis le bout distant, les ports 80, 81, 2019 et 9000 de l'adresse de Gatewarden sont fermés ; le ping répond.
- `wireguard-go` choisit lui-même la version de gVisor : ne pas la monter à part.
- Non essayé : vraie ligne Internet et vraie box, UDP bloqué, exécution sur ARM64 (la compilation passe), UDP à travers le connecteur.

## Review Focus

- Isolement : un connecteur hostile essaie d'atteindre l'administration, le portail, un autre connecteur, le réseau de Docker, d'envoyer depuis une autre adresse que la sienne, ou répond n'importe quoi au protocole (réponse sans fin, muette, énorme).
- Coupures : pendant un envoi, un WebSocket ou un téléchargement ; connecteur qui change d'adresse ; Gatewarden qui redémarre ou change d'adresse IP publique ; connecteur désactivé alors que des sites l'emploient.
- Concurrence : modifier un connecteur n'interrompt pas les autres ; cibles ajoutées et retirées sous la charge, sans fuite de connexions, de sockets ni de mémoire.
- Restauration : sauvegarde de la 0.4.0 ; sauvegarde avec connecteurs sur une installation sans port ouvert ; même jeton lancé deux fois ; deux Gatewarden actifs avec la même clé.
- `GATEWARDEN_ALLOW` : nom qui mène à une adresse non permise, IPv6, majuscules, liste mal écrite (le connecteur refuse de démarrer plutôt que de tout permettre).

---

### Tâche 1 : décrire un connecteur

**Files:** Create `internal/tunnel/{connector,keys,token}.go`, `internal/store/connectors.go`, `internal/store/migrations/0009_connectors.sql`, `docker-compose.connectors.yml`, et tests. Modify `internal/settings`, `internal/store/{snapshot,hosts,streams}.go`, `internal/host/{host,validate,diff}.go`, `internal/stream/stream.go`.

**Interfaces — Produces:**

- `tunnel.Connector{ID int64; Name string; Address netip.Addr; Enabled bool; Version int}`, `Validate() []host.FieldError`. Clé publique et clé partagée sont lues à part, jamais en JSON.
- `tunnel.NewKey() Key`, `Key.Public() Key`.
- `tunnel.Token{Endpoint string; Server, Private, Shared Key; Address netip.Addr}`, `Token.String()` (`gwc1_` + base64url), `ParseToken(string) (Token, error)`.
- `host.Host.ConnectorID *int64` et `stream.Stream.ConnectorID *int64` (`connectorId`), `null` = réseau local.
- `Settings.WireGuardPort int` (`GATEWARDEN_WIREGUARD_PORT`) ; 0 = connecteurs non proposés.
- Table `connector_settings` (une ligne) : clé privée de Gatewarden, créée avec le premier connecteur ; adresse publique annoncée (nom ou IP, port).

- [ ] **Step 1 :** `TestConnectorValidation` : nom requis et unique ; adresse publique requise avant le premier connecteur, refusée si elle est locale (`localhost`, `127.0.0.1`).
- [ ] **Step 2 :** adresses internes : `198.18.77.1` pour Gatewarden, puis la première libre de `198.18.77.0/24` (plage réservée aux essais ; elle reste en mémoire, aux deux bouts). `TestAddress` : pas de doublon, 253 connecteurs au plus, une adresse libérée resservie.
- [ ] **Step 3 :** `TestToken` : aller-retour ; jeton tronqué, altéré ou d'une version inconnue refusé avec un message clair, sans le répéter.
- [ ] **Step 4 :** supprimer un connecteur employé est refusé, avec la liste des sites et des streams. Un stream à travers un connecteur garde les autres contrôles de saisie.
- [ ] **Step 5 :** `TestMigrateConnectors` : base en version 8 → tout sur le réseau local, rien d'autre ne change. Commit `feat: describe connectors`.

### Tâche 2 : le tunnel et ses deux bouts

**Files:** Create `internal/tunnel/netstack.go` (repris de `wireguard-go`, licence en tête), `internal/tunnel/{protocol,gateway,agent}.go`, `cmd/connector/main.go`, et tests. Modify `go.mod`.

**Interfaces — Produces:**

- Protocole, sur TCP dans le tunnel, une connexion par connexion relayée : Gatewarden envoie une ligne JSON `{"v":1,"network":"tcp","target":"jellyfin:8096"}`, le connecteur répond `{"v":1,"version":"0.5.0","error":""}`, puis les octets passent. Lignes de 4 Kio au plus, 5 s pour répondre. En `udp`, la réponse donne un port du tunnel ; la session dure autant que la connexion.
- `tunnel.NewGateway(Options{Port int; SocketDir string}) *Gateway` ; `Apply(ctx, State{Key; Connectors; Routes []Route}) error` ne touche que ce qui change ; `Close()`.
- `tunnel.Route{ConnectorID int64; Network, Target string}` ; `Route.Dial(socketDir) string` : `unix//…` en TCP, `udp/127.0.0.1:port` en UDP.
- `Gateway.Status() map[int64]Status{LastHandshake int64; Endpoint, Version, LastError string; Received, Sent int64}`.
- `tunnel.RunAgent(ctx, AgentOptions{Token; Allow; Dialer; Log}) error`.

- [ ] **Step 1 :** `TestTunnel`, les deux bouts dans le même test : requête servie ; clé partagée fausse ou connecteur inconnu ignorés sans réponse ; cible refusée, introuvable ou muette → la bonne erreur dans `LastError`.
- [ ] **Step 2 :** `TestIsolation` : depuis le connecteur, aucun port de Gatewarden ne répond ; un paquet pour un autre connecteur, ou venu d'une autre adresse, est jeté ; le connecteur n'accepte que Gatewarden. `FuzzProtocol` : jamais de panique, mémoire bornée.
- [ ] **Step 3 :** `TestCut` : connecteur muet → première erreur en moins de 15 s, les suivantes en 5 s, même avec 32 connexions ouvertes ; un transfert lent mais vivant de plus de 30 s n'est pas coupé ; au retour, la première requête passe.
- [ ] **Step 4 :** `TestAllow` : chaque cas de la « Review Focus » ; l'adresse contrôlée est celle réellement jointe.
- [ ] **Step 5 :** `TestRelayUDP` : une session par visiteur, fermée après 60 s de silence ; 1 000 au plus par stream, la plus ancienne cède sa place.
- [ ] **Step 6 :** `TestApply`, sous `-race` : ajouter, modifier ou retirer un connecteur pendant qu'un téléchargement passe par un autre ; 200 changements sans fuite de goroutine ni de socket.
- [ ] **Step 7 :** `cmd/connector` : `GATEWARDEN_TOKEN` ou `GATEWARDEN_TOKEN_FILE` ; dit une fois « connecté » ou « Gatewarden ne répond pas à … : port UDP fermé, ou jeton renouvelé ? » ; résout de nouveau l'adresse de Gatewarden tant qu'il ne répond pas ; `connector health` pour Docker. Commit `feat: tunnel to a remote connector`.

### Tâche 3 : l'image du connecteur

**Files:** Modify `Dockerfile` (cible `connector`), `scripts/licences.sh`, `.github/workflows/{tests,release}.yml`. Create `test/image/connector.sh`.

- [ ] **Step 1 :** image `scratch`, utilisateur 65534, certificats inutiles donc absents, licences, étiquettes et version comme l'image principale ; sonde de santé ; moins de 15 Mo.
- [ ] **Step 2 :** `connector.sh` : version, licences, aucun port déclaré, démarre avec les seuls droits du fichier Compose fourni, s'arrête en moins de 2 s.
- [ ] **Step 3 :** publication : les deux images, essayées sur les deux architectures avant que `X.Y` n'avance pour l'une ou l'autre. Commit `build: connector image`.

### Tâche 4 : brancher Caddy et l'API

**Files:** Create `internal/api/connectors.go`, et tests. Modify `internal/caddycfg/build.go`, `internal/api/{service,router,streams,health}.go`, `cmd/gatewarden/main.go`.

| Route | Rôle |
|---|---|
| `GET /api/connectors` | port ouvert ou `null`, adresse annoncée, connecteurs et leur état |
| `POST /api/connectors` | crée ; répond avec le jeton et le `docker-compose.yml`, cette fois seulement |
| `PUT`, `DELETE /api/connectors/{id}` | modifie, supprime |
| `POST /api/connectors/{id}/renew` | nouveau jeton ; l'ancien ne marche plus |
| `POST /api/connectors/{id}/test` | essaie une cible depuis le connecteur et dit ce qui se passe |
| `PUT /api/connectors/settings` | adresse publique de Gatewarden |

- [ ] **Step 1 :** `TestConnectorConfig` : `dial` vers la socket, `server_name` = nom ou adresse de la cible en HTTPS, `Host` inchangé ; sans connecteur, configuration identique octet pour octet à celle de la 0.4.0.
- [ ] **Step 2 :** `TestApplyOrder` : relais prêts avant Caddy, anciens relais fermés après. Configuration refusée par Caddy → relais remis comme avant.
- [ ] **Step 3 :** port UDP déjà pris : Gatewarden démarre, les autres sites marchent, l'interface le dit.
- [ ] **Step 4 :** `TestConnectorSecrets` : clés et jeton absents de toutes les réponses hors création et renouvellement, des journaux et du journal des changements ; 401 sans session sur chaque route.
- [ ] **Step 5 :** mesurer comme `TestAccessThroughput`, l'écrire dans `phase0/RESULTS.md`. **Objectif : au moins 35 % du débit direct.** Commit `feat: reach targets through connectors`.

### Tâche 5 : l'interface

**Files:** Create `web/src/pages/Connectors.svelte`, `web/src/components/ConnectorForm.svelte`, et tests. Modify `HostForm.svelte`, `Streams.svelte`, `Dashboard.svelte`, `Requests.svelte`, `Layout.svelte`, `App.svelte`, `api.ts`, locales.

- [ ] **Step 1 :** page « Connecteurs » : nom, sites servis, état en clair (« Connecté », « Muet depuis 12 min », « Jamais connecté », « Mise à jour à faire »). Port non ouvert : la page donne les deux lignes à mettre dans `.env`, comme pour les streams.
- [ ] **Step 2 :** création : un nom, puis le `docker-compose.yml` à copier ou télécharger, la commande à lancer, et l'état qui passe à « Connecté » de lui-même. Quitter sans avoir copié demande confirmation. Le fichier explique comment rejoindre le réseau Docker des services à publier.
- [ ] **Step 3 :** fiche d'un site et d'un stream : « Où est la cible ? », seulement si un connecteur existe, avec un bouton « Essayer » qui dit si le connecteur joint la cible, et sinon pourquoi.
- [ ] **Step 4 :** tableau de bord : avertissement si un connecteur qui sert des sites est muet. Page « Requêtes » : un 502 d'un site distant renvoie vers son connecteur. Commit `feat: connectors page`.

### Tâche 6 : documentation et vérification d'ensemble

**Files:** Modify `README.md`, `CHANGELOG.md`, `docs/installation.md`, `docs/developpement.md`, la spec, `test/e2e/*`, `test/browser/check.mjs`, `test/upgrade/check.sh`.

- [ ] **Step 1 :** guide « Publier un service distant », trois exemples complets : un conteneur voisin, une machine du réseau distant, la machine hôte. Dire ce que voit la cible (l'adresse du connecteur ; celle du visiteur est dans `X-Forwarded-For`, absente pour un stream), le risque du choix 5 et `GATEWARDEN_ALLOW`, que faire si l'adresse publique change, et comment mettre à jour un connecteur.
- [ ] **Step 2 :** E2E `TestConnector` : connecteur lancé avec **le fichier fourni par l'API, sans retouche**, sur un réseau que Gatewarden ne voit pas ; site HTTP, HTTPS, WebSocket, streams TCP et UDP ; `host.docker.internal` ; deux connecteurs dont les cibles ont le même nom ; coupure et retour ; redémarrage de Gatewarden ; sauvegarde et restauration sans toucher au connecteur ; aucun port publié.
- [ ] **Step 3 :** mise à jour réelle depuis `ghcr.io/xavfmp/gatewarden:0.4.0` et restauration d'une sauvegarde 0.4.0. `check.sh` part désormais de la 0.4.0. L'image principale tourne avec les seuls droits qu'elle a aujourd'hui.
- [ ] **Step 4 :** Chromium, 1280 et 375 px, au clavier aussi ; suites complètes, deux plateformes. Commit `docs: describe connectors`, puis relecture indépendante de la branche.

## À vérifier par l'auteur

- Un vrai service distant, par votre ligne Internet : débit, et retour du tunnel après une coupure de la box. Le port UDP 51820 doit être renvoyé vers Gatewarden sur votre routeur.
- À la première publication, GitHub crée l'image du connecteur en privé : vous seul pouvez la rendre publique, comme pour la première.

## Hors de ce plan

- VPN pour téléphones et ordinateurs (choix 1).
- WireGuard ordinaire à l'autre bout (choix 6).
- Découvrir seul les conteneurs à publier : il faudrait donner au connecteur la socket de Docker, donc le contrôle de la machine.
- Passer par TCP 443 quand un réseau bloque l'UDP.
- Récupérer un certificat ou lire un annuaire LDAP à travers un connecteur.
- Mise à jour automatique des connecteurs.
