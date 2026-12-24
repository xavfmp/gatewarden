# Gatewarden phase 5 : tunnels WireGuard — plan d'implémentation

> **Exécution :** superpowers:executing-plans, tâche par tâche, tests d'abord ; une relecture indépendante de la branche à la fin.

**Goal:** publier un service qui se trouve ailleurs (autre maison, serveur loué, réseau sans adresse publique) comme s'il était sur le réseau local, sans ouvrir de port là-bas.

**Architecture:** la machine distante appelle Gatewarden avec un WireGuard ordinaire. Gatewarden tient l'autre bout en mémoire, dans son propre processus (`wireguard-go` et la pile réseau de gVisor), sans interface réseau ni droit supplémentaire. Caddy joint une cible distante par une socket Unix que Gatewarden relaie dans le tunnel.

**Tech Stack:** ajoute `golang.zx2c4.com/wireguard` (MIT) et `gvisor.dev/gvisor` (Apache 2.0), compatibles avec l'AGPL-3.0. Pas de conteneur de plus.

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md` (phase 5). La spec renvoie le détail à ce plan : « Choix de ce plan » en tient lieu de design.

## Global Constraints

- Docker pour tout ; x86_64 et ARM64 ; AGPL-3.0.
- Tout documenté, dans le code aussi. Interface FR et EN, aucun texte en dur ; utilisable au clavier et à 375 px.
- Commits sans mention d'assistant ; rien n'est poussé ni publié sans l'accord de l'auteur.
- Une migration livrée ne change plus : ce lot ajoute `0009`.
- **Aucun droit de plus pour le conteneur** : ni `NET_ADMIN`, ni `/dev/net/tun`, ni module du noyau.
- **Sans tunnel, rien ne change** : même configuration de Caddy qu'en 0.4.0, aucun port UDP ouvert. Un tunnel en panne ne touche que ses sites.
- **Un tunnel ne donne accès à rien côté Gatewarden** : ni administration, ni autres sites par ce chemin, ni autre tunnel, ni réseau local.
- Une clé privée n'apparaît ni dans les journaux, ni dans le journal des changements, ni dans une réponse de l'API, sauf le fichier de la machine distante, montré une fois.

## Choix de ce plan (à contester)

1. **Un tunnel sert à atteindre des cibles distantes.** Ce n'est pas un VPN pour téléphones ou ordinateurs : c'est un autre besoin (accès au réseau de la maison), que la pile en mémoire permettrait dans un lot suivant. **C'est le choix qui change le plus ce qui sera construit.**
2. **C'est toujours la machine distante qui appelle.** Gatewarden est joignable d'Internet par nature ; l'autre côté n'a ni port à ouvrir, ni adresse fixe à avoir. Conséquence : on ne peut pas brancher Gatewarden sur un serveur WireGuard existant.
3. **WireGuard en mémoire plutôt que celui du noyau.** Il coûte la moitié du débit (voir les mesures), mais évite de donner au conteneur le contrôle du réseau.
4. **À l'autre bout, un WireGuard standard**, sans logiciel de Gatewarden : `wg-quick`, un routeur, une box qui le propose. Gatewarden fournit le fichier de configuration.
5. **Un site choisit son tunnel** dans une liste, « Réseau local » par défaut. Sa cible est alors une **adresse IP**, pas un nom : les noms du réseau distant ne sont pas connus d'ici.
6. **Chaque tunnel déclare les adresses joignables** (`192.168.1.10/32` ou `192.168.1.0/24`). Deux tunnels ne peuvent pas déclarer la même : WireGuard ne saurait pas où envoyer. Deux maisons en `192.168.1.0/24` se règlent en déclarant les seules machines utiles ; si elles ont aussi la même adresse, il faut en changer une.
7. **Streams TCP et UDP compris** : un serveur de jeu ou de messagerie distant est un cas courant.
8. **Clé partagée en plus, toujours**, créée par Gatewarden : elle protège les échanges enregistrés aujourd'hui contre un futur ordinateur quantique, comme ML-KEM pour les sites.
9. **La clé privée distante est créée par Gatewarden, montrée une fois, jamais gardée.** Qui préfère la créer là-bas colle seulement sa clé publique.
10. Port UDP `51820`, à ouvrir par un fichier Compose de plus, comme les streams. Version prévue : `v0.5.0`.

## Faits vérifiés (essais du 2026-12-24, 8 cœurs, les deux bouts sur la même machine)

Conteneur de Gatewarden avec `--cap-drop ALL --cap-add NET_BIND_SERVICE` ; à l'autre bout, `wireguard-go` sur une interface réseau, réglé par l'outil `wg` avec un fichier standard ; 32 connexions, réponse minuscule.

| | Direct | Par le tunnel |
|---|---|---|
| Requêtes/s | 39 700 | 18 600 |
| p50 / p99 | 0,7 / 2,8 ms | 1,6 / 4,1 ms |
| Recevoir, une connexion | 1 339 Mio/s | 354 Mio/s |
| Envoyer, une connexion | 2 259 Mio/s | 154 Mio/s |

- La ligne Internet limitera avant le tunnel : 154 Mio/s font environ 1,3 Gbit/s. Mémoire de l'essai : 14 Mio au repos, 75 à 180 Mio après la charge.
- **Coupure mal vue par défaut :** tunnel coupé, une connexion déjà ouverte reste muette plus de 20 s. Avec un délai TCP de 8 s et des sondes, Caddy répond 502 après 21 s (il essaie plusieurs vieilles connexions), puis en 5 s. Il faut donc fermer toutes les connexions d'un tunnel dès que l'une expire. `netstack.Net` ne donne pas accès à ces réglages : Gatewarden garde sa propre version de ce fichier (licence MIT).
- Le tunnel revient seul après une coupure et après un redémarrage du bout distant.
- **HTTPS vers la cible :** à travers une socket Unix, Caddy annonce le nom `/tmp/tls.sock` et, sans `Host` explicite, répond 502. Il faut fixer `server_name` à l'adresse de la cible ; `Host` l'est déjà par Gatewarden.
- Streams : TCP par socket Unix et UDP par un port local relayé fonctionnent avec `caddy-l4`.
- Depuis le bout distant, les ports 80, 81, 2019 et 9000 de l'adresse de Gatewarden sont fermés ; le ping répond.
- `wireguard-go` choisit lui-même la version de gVisor à employer : ne pas la monter à part. Aucune version de nos autres dépendances n'a dû baisser.
- Non essayé : vraie ligne Internet, WireGuard du noyau au bout distant (même protocole), exécution sur ARM64 (la compilation passe).

## Review Focus

- Isolement : un bout distant hostile essaie d'atteindre l'administration, le portail, un autre tunnel, le réseau de Docker, ou d'envoyer depuis une adresse qui n'est pas la sienne.
- Coupures : tunnel coupé pendant un envoi, un WebSocket ou un téléchargement ; bout distant qui change d'adresse ; redémarrage de Gatewarden ; tunnel désactivé alors que des sites l'emploient.
- Concurrence : modifier un tunnel n'interrompt pas les autres ; relais ajoutés et retirés sous la charge, sans fuite de connexions, de sockets ni de mémoire.
- Restauration : sauvegarde de la 0.4.0, sauvegarde avec tunnels sur une installation sans port ouvert, deux Gatewarden actifs avec la même clé.
- Saisies : réseaux qui se recouvrent (`10.0.0.0/8` et `10.1.0.0/16`), `0.0.0.0/0`, IPv6, adresse interne du tunnel, clé publique en double ou égale à celle de Gatewarden.

---

### Tâche 1 : décrire un tunnel

**Files:** Create `internal/tunnel/{tunnel,keys,config}.go`, `internal/store/tunnels.go`, `internal/store/migrations/0009_tunnels.sql`, `docker-compose.wireguard.yml`, et tests. Modify `internal/settings`, `internal/store/{snapshot,hosts,streams}.go`, `internal/host/{host,validate,diff}.go`, `internal/stream/stream.go`.

**Interfaces — Produces:**

- `tunnel.Tunnel{ID int64; Name, PublicKey string; Address netip.Addr; Networks []netip.Prefix; Enabled bool; Version int}`, `Validate(others []Tunnel) []host.FieldError`. La clé partagée est lue à part, jamais en JSON.
- `tunnel.NewKey() Key`, `Key.Public() Key`, `Key.String()` (base64).
- `tunnel.ClientConfig(t Tunnel, private *Key, shared Key, server Server) string`, avec `Server{PublicKey Key; Endpoint string}`.
- `host.Host.TunnelID *int64` et `stream.Stream.TunnelID *int64` (`tunnelId`), `null` = réseau local.
- `Settings.WireGuardPort int` (`GATEWARDEN_WIREGUARD_PORT`) ; 0 = tunnels non proposés.
- Table `tunnel_settings` (une ligne) : clé privée de Gatewarden, adresse publique annoncée. Clé créée avec le premier tunnel.

- [ ] **Step 1 :** `TestTunnelValidation` : nom requis ; adresses et réseaux IPv4 ou IPv6, 32 au plus, remis à leur début (`192.168.1.5/24` → `192.168.1.0/24`) ; refus de `/0`, des adresses locales ou de diffusion, du réseau interne, d'un recouvrement avec un autre tunnel (code `network_taken`, nom de l'autre tunnel), d'une clé publique invalide ou déjà prise.
- [ ] **Step 2 :** adresses internes : `198.18.77.1` pour Gatewarden, puis la première libre de `198.18.77.0/24` pour chaque tunnel (plage réservée aux essais, donc absente des réseaux domestiques ; `100.64.0.0/10` gênerait Tailscale). `TestAddress` : pas de doublon, 253 tunnels au plus, une adresse libérée resservie.
- [ ] **Step 3 :** `TestClientConfig` : fichier complet au caractère près ; MTU 1380 (passe aussi en PPPoE et sur IPv6) ; `AllowedIPs` réduit à l'adresse de Gatewarden ; `PersistentKeepalive = 25` ; lignes `PostUp`/`PostDown` de routage seulement si un réseau est déclaré ; `PrivateKey = <votre clé>` quand la clé a été créée là-bas.
- [ ] **Step 4 :** un site ou un stream à travers un tunnel : cible en adresse IP (`tunnel_needs_ip`) comprise dans ses réseaux ou égale à son adresse (`not_in_tunnel`). Supprimer un tunnel employé, ou lui retirer un réseau employé, est refusé avec la liste des sites.
- [ ] **Step 5 :** `TestMigrateTunnels` : base en version 8 → tout sur le réseau local, rien d'autre ne change. Commit `feat: describe tunnels`.

### Tâche 2 : le bout du tunnel en mémoire

**Files:** Create `internal/tunnel/netstack.go` (repris de `wireguard-go`, licence en tête), `internal/tunnel/{device,relay}.go`, et tests. Modify `go.mod`, `scripts/licences.sh` si gVisor lui échappe.

**Interfaces — Produces:**

- `tunnel.New(Options{Port int; SocketDir string}) *Manager` ; `Apply(ctx, State{Key; Tunnels; Routes []Route}) error` ne touche que ce qui change ; `Close()`.
- `tunnel.Route{TunnelID int64; Network string /* tcp, udp */; Target netip.AddrPort}` ; `Route.Dial(socketDir string) string` : `unix//…` en TCP, `udp/127.0.0.1:port` en UDP.
- `Manager.Status() map[int64]Status{LastHandshake int64; Endpoint string; Received, Sent int64}`.

- [ ] **Step 1 :** `TestTunnel`, deux bouts en mémoire dans le même test : requête servie, clé partagée fausse refusée, bout inconnu ignoré sans réponse.
- [ ] **Step 2 :** `TestIsolation` : depuis le bout distant, aucun port TCP ou UDP de Gatewarden ne répond ; un paquet pour un autre tunnel, ou venu d'une adresse non déclarée, est jeté.
- [ ] **Step 3 :** `TestCut` : bout distant muet → première erreur en moins de 15 s, connexions suivantes en 5 s, même avec 32 connexions ouvertes ; un transfert lent mais vivant de plus de 30 s n'est pas coupé ; au retour, la première requête passe.
- [ ] **Step 4 :** `TestRelayUDP` : chaque visiteur a sa session, fermée après 60 s de silence ; 1 000 sessions au plus par stream, la plus ancienne cède sa place.
- [ ] **Step 5 :** `TestApply`, sous `-race` : ajouter, modifier ou retirer un tunnel pendant qu'un téléchargement passe par un autre ; 200 changements sans fuite de goroutine ni de socket. Commit `feat: in-memory WireGuard endpoint`.

### Tâche 3 : brancher Caddy et l'API

**Files:** Create `internal/api/tunnels.go`, et tests. Modify `internal/caddycfg/build.go`, `internal/api/{service,router,streams,health}.go`, `cmd/gatewarden/main.go`.

| Route | Rôle |
|---|---|
| `GET /api/tunnels` | port ouvert ou `null`, adresse annoncée, tunnels et leur état |
| `POST /api/tunnels` | crée ; répond avec le fichier de configuration, montré cette fois seulement |
| `PUT`, `DELETE /api/tunnels/{id}` | modifie, supprime |
| `POST /api/tunnels/{id}/renew` | nouvelles clés, nouveau fichier ; l'ancien ne marche plus |
| `PUT /api/tunnels/settings` | adresse publique de Gatewarden |

- [ ] **Step 1 :** `TestTunnelConfig` : `dial` vers la socket, `server_name` = adresse de la cible en HTTPS, `Host` inchangé ; sans tunnel, configuration identique octet pour octet à celle de la 0.4.0.
- [ ] **Step 2 :** ordre d'application : relais prêts avant Caddy, anciens relais fermés après. Configuration refusée par Caddy → tunnels remis comme avant. `TestApplyOrder`.
- [ ] **Step 3 :** port UDP déjà pris : Gatewarden démarre, les autres sites marchent, l'interface le dit.
- [ ] **Step 4 :** `TestTunnelSecrets` : clés absentes de toutes les réponses hors création et renouvellement, des journaux du conteneur et du journal des changements ; 401 sans session sur chaque route.
- [ ] **Step 5 :** mesurer comme `TestAccessThroughput`, l'écrire dans `phase0/RESULTS.md`. **Objectif : au moins 40 % du débit direct.** Commit `feat: reach targets through tunnels`.

### Tâche 4 : l'interface

**Files:** Create `web/src/pages/Tunnels.svelte`, `web/src/components/TunnelForm.svelte`, et tests. Modify `HostForm.svelte`, `Streams.svelte`, `Dashboard.svelte`, `Layout.svelte`, `App.svelte`, `api.ts`, locales.

- [ ] **Step 1 :** page « Tunnels » : nom, adresses joignables, sites servis, état en clair (« Connecté », « Muet depuis 12 min », « Jamais connecté »). État jugé sur la dernière poignée de main : 3 minutes au plus. Port non ouvert : la page donne les deux lignes à mettre dans `.env`, comme pour les streams.
- [ ] **Step 2 :** création : nom, adresses joignables, clé créée ici ou là-bas. Puis le fichier à copier ou télécharger, l'endroit où le mettre, la commande à lancer, et l'état qui passe à « Connecté » de lui-même. Quitter sans avoir copié demande confirmation.
- [ ] **Step 3 :** fiche d'un site et d'un stream : « Où est la cible ? », seulement si un tunnel existe. Une adresse hors du tunnel choisi propose de l'y ajouter.
- [ ] **Step 4 :** tableau de bord : avertissement si un tunnel qui sert des sites est muet. Page « Requêtes » : un 502 d'un site distant dit d'abord de regarder le tunnel. Commit `feat: tunnels page`.

### Tâche 5 : documentation et vérification d'ensemble

**Files:** Modify `README.md`, `CHANGELOG.md`, `docs/installation.md`, `docs/developpement.md`, la spec, `test/e2e/*`, `test/browser/check.mjs`, `test/upgrade/check.sh`, `test/image/check.sh`.

- [ ] **Step 1 :** guide « Publier un service distant », deux exemples complets : une machine Linux qui est la cible, et une qui ouvre la voie vers son réseau. Dire ce que voit la cible (l'adresse du tunnel ; celle du visiteur est dans `X-Forwarded-For`, absente pour un stream), ce que le tunnel n'ouvre pas, que faire si l'adresse publique ou la clé change, et qu'une cible UDP à plusieurs adresses doit répondre par celle qu'on lui demande.
- [ ] **Step 2 :** E2E `TestTunnel` : un conteneur distant, sur un réseau Docker que Gatewarden ne voit pas, lancé avec **le fichier fourni par l'API, sans retouche** ; site HTTP, HTTPS, WebSocket, streams TCP et UDP ; coupure et retour ; redémarrage de Gatewarden ; sauvegarde et restauration sans refaire le fichier distant.
- [ ] **Step 3 :** même essai avec le WireGuard du noyau si la machine de test le propose ; sinon le test le dit.
- [ ] **Step 4 :** mise à jour réelle depuis `ghcr.io/xavfmp/gatewarden:0.4.0` et restauration d'une sauvegarde 0.4.0. `check.sh` part désormais de la 0.4.0. L'image tourne avec les seuls droits qu'elle a aujourd'hui.
- [ ] **Step 5 :** Chromium, 1280 et 375 px, au clavier aussi ; suites complètes, deux plateformes. Commit `docs: describe tunnels`, puis relecture indépendante de la branche.

## À vérifier par l'auteur

Un vrai service distant, par votre ligne Internet : débit, et retour du tunnel après une coupure de la box. Le port UDP 51820 doit être renvoyé vers Gatewarden sur votre routeur.

## Hors de ce plan

- VPN pour téléphones et ordinateurs (choix 1), et code QR qui irait avec.
- Se connecter à un serveur WireGuard existant (choix 2).
- Noms de machines du réseau distant (choix 5) ; même réseau dans deux maisons sans changer d'adresse (choix 6).
- Relier deux réseaux distants entre eux.
- Récupérer un certificat ou lire un annuaire LDAP à travers un tunnel.
