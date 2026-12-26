# Développer Gatewarden

Seul Docker est nécessaire.

```sh
sh scripts/test.sh        # tests Go et interface
sh scripts/test.sh go     # Go seul (avec le vrai binaire Caddy)
sh scripts/test.sh web    # interface : tests et vérification des types
sh test/e2e/run.sh        # bout en bout : image complète, ACME de test, restauration
sh test/image/check.sh gatewarden:e2e dev   # contenu de l'image
sh test/image/connector.sh gatewarden-connector:e2e dev   # image du connecteur
sh test/crowdsec/check.sh gatewarden:e2e    # CrowdSec réel (Internet requis, absent de la CI)
sh test/crowdsec/check.sh gatewarden:e2e unique   # le même, avec le fichier de deploy/
sh test/compose/check.sh                    # fichier unique, options activées ou non
sh test/browser/run.sh gatewarden:e2e       # portail, passkeys, suivi du trafic et connecteur dans un vrai Chromium
sh test/upgrade/check.sh gatewarden:e2e     # mise à jour depuis la dernière version publiée
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

## Organisation

| Dossier | Contenu |
|---------|---------|
| `cmd/gatewarden` | Démarrage : base, Caddy, serveur de l'interface |
| `cmd/connector` | Connecteur, lancé près des services distants ; image à part |
| `internal/connector` | Modèle de connecteur : clés, jeton, fichier Compose, routes. Sans réseau |
| `internal/tunnel` | Les deux bouts du tunnel : `gateway.go` ici, `agent.go` là-bas |
| `internal/store` | SQLite et migrations (`migrations/`) |
| `internal/host` | Modèle d'hôte (proxy, redirection, 404) et validation |
| `internal/stream` | Modèle de stream TCP/UDP et validation |
| `internal/caddycfg` | Configuration Caddy générée depuis les hôtes et les streams |
| `internal/certs` | État des certificats, lecture des certificats importés |
| `internal/engine` | Processus Caddy et chargement par socket Unix |
| `internal/backup` | Sauvegarde chiffrée ; `restore.go` la met en place au démarrage |
| `internal/version` | Version et adresse du code, fixées à la compilation |
| `internal/auth` | Mots de passe, jetons, limitation |
| `internal/portal` | Connexion des membres et contrôle d'accès ; seul Caddy lui parle |
| `internal/directory` | Annuaire LDAP, en lecture seule |
| `internal/api` | API JSON ; `changes.go` applique un changement en tout ou rien |
| `internal/waf` | Événements du pare-feu, lus dans les journaux de Caddy |
| `internal/caddylog` | Découpe des journaux de Caddy en lignes |
| `internal/logs` | Requêtes et statistiques : lecture, écriture par lots et recherche dans `logs.db` |
| `internal/geoip` | Pays d'une adresse, d'après la base DB-IP Lite embarquée ; `scripts/countries.sh` la refait ; `updater.go` la remplace chaque mois si on le demande |
| `internal/crowdsec` | État de CrowdSec et bannissements ; Caddy applique les refus |
| `internal/dnsprovider` | Catalogue des fournisseurs DNS |
| `web` | Interface Svelte, embarquée dans le binaire ; `src/portal` est le portail, construit à part |
| `caddy/dns` | Fournisseurs DNS dont le module d'origine n'a pas de licence |
| `caddy/disk` | Module Caddy : garde 1 Gio libre pendant l'analyse des envois de fichiers |
| `caddy/wasi` | Module Caddy : opérateurs rapides pour le WAF, et mémoire des formulaires limitée |
| `phase0` | Banc de validation du choix de Caddy |

## Ajouter un fournisseur DNS

1. `--with github.com/caddy-dns/<id>@<version>` dans le `Dockerfile` (vérifiez sa
   licence).
2. Une entrée dans `internal/dnsprovider/catalog.go` : le formulaire de
   l'interface en découle.
3. Ses libellés `dnsField.<réglage>` dans les deux fichiers de langue.
4. `sh test/image/check.sh`, puis `sh scripts/test.sh go` : Caddy y vérifie chaque
   nom de réglage.

## Portail des membres

Caddy interroge `internal/portal` par une socket Unix avant chaque requête d'un site
réservé. L'en-tête `X-Gatewarden-Role`, que Caddy pose lui-même, dit ce qui est demandé :
contrôler un accès, servir une adresse `/.gatewarden/` d'un site, ou servir le portail.
Chaque site a son propre cookie, obtenu contre un code à usage unique (`handoff.go`) : un
site compromis n'apprend rien qui ouvre les autres.

- Dans le doute, l'accès est refusé.
- Le portail est public : il ne sert que `web/dist-portal` et ne doit importer ni page ni
  texte de l'administration.
- Toute écriture qui change un accès passe par `store.Tx` ou incrémente la génération de la
  base : c'est ce qui efface les sessions gardées en mémoire (`view.go`).

## Requêtes et statistiques

Caddy écrit une ligne JSON par requête sur sa sortie standard (`caddycfg/accesslog.go`).
`internal/logs` la nettoie (`line.go`), la compte par heure, puis l'écrit par lots dans
`logs.db`, une base à part : la perdre ne coûte que l'historique, et elle ne va pas dans les
sauvegardes.

- Lire ne doit jamais bloquer Caddy : si la file est pleine, le détail est abandonné et
  compté, pas les statistiques.
- Ce qui vient d'un visiteur est hostile : longueurs bornées, paramètres vidés de leur
  valeur avant tout enregistrement.
- Pas d'index plein texte : une recherche lit les lignes du plus récent au plus ancien, par
  tranches de temps bornées. `TestSearchSpeed` et `TestLogThroughput` mesurent les débits
  (`BENCH=1`, voir `phase0/RESULTS.md`).

## Connecteurs

WireGuard tourne en mémoire aux deux bouts (`wireguard-go` et `netstack`) : ni carte réseau,
ni droit particulier. Caddy n'en sait rien : pour chaque cible distante, `gateway.go` ouvre
une porte locale (socket Unix en TCP, port de `127.0.0.1` en UDP) et y relaie ce qui passe.

- Par connexion, une ligne JSON demande la cible, une autre répond (`protocol.go`). Ce que dit
  l'autre bout est hostile dans les deux sens : tailles bornées, `FuzzProtocol`.
- Le connecteur seul applique `GATEWARDEN_ALLOW`, sur l'adresse obtenue et pas seulement sur
  le nom.
- Une connexion de contrôle, avec un échange toutes les 5 s, dit s'il est là. Quand elle
  tombe, tout ce qui passait par le tunnel est fermé.
- Ordre d'un changement : ouvrir les portes, charger Caddy, valider la base, puis fermer les
  anciennes portes. Un échec ramène les tunnels à l'état de la base.
- La base garde la clé privée de Gatewarden et, pour chaque connecteur, sa clé publique et
  la clé partagée. La clé privée du connecteur n'est que dans son jeton, jamais gardée.
- Changer `protocol.go` : augmentez `protocolVersion`, et gardez la réponse lisible par
  l'ancien bout. Un connecteur se met à jour après Gatewarden.
- `TestRemoteThroughput` mesure le débit (`BENCH=1`, voir `phase0/RESULTS.md`).

## Règles

- Aucun secret (mot de passe, phrase secrète, identifiant DNS ou LDAP, clé privée, lien
  d'invitation, jeton de connecteur) dans une
  réponse de l'API, le journal ou les traces : les messages de Caddy passent par
  `dnsprovider.Redactor`.
- La base fait foi : si Caddy refuse une configuration, rien n'est enregistré.
- Caddy accepte sans erreur deux streams sur un même port, ou une variable
  `{env.X}` dans une cible : c'est à Gatewarden de les refuser.
- Tout texte affiché passe par `web/src/lib/locales/` (français et anglais) ; un
  test vérifie que chaque code d'erreur et chaque action du journal sont traduits.
- Rien d'actif ne change avant qu'une restauration soit entièrement vérifiée ; la
  mise en place n'est faite que de renommages et reprend après une coupure.
- Tout module Go ajouté doit avoir un fichier de licence : `scripts/licences.sh`
  arrête la construction sinon.
- Tout est documenté, dans le code aussi.
- Une migration publiée ne change plus ; on en ajoute une.

## Publier une version

1. `sh scripts/countries.sh` refait la base des pays du mois ; lancez les tests, puis enregistrez-la.
2. Dans `CHANGELOG.md`, remplacez « (à venir) » par la date : `## 0.1.0 (2027-01-15)`.
3. Pour une nouvelle version `0.Y`, changez la valeur par défaut de
   `GATEWARDEN_VERSION` dans `docker-compose.yml`, `deploy/docker-compose.yml`,
   `deploy/.env.example` et `docs/installation.md`.
4. Une fois les tests passés sur GitHub, poussez l'étiquette :
   `git tag v0.1.0 && git push origin v0.1.0`.

`release.yml` rejoue tous les tests, publie `X.Y.Z` des deux images, les essaie sur les deux
architectures, puis fait avancer `X.Y`. Il n'y a pas d'étiquette `latest` : une
installation ne change pas de version mineure sans le vouloir.

La première fois : le dépôt doit être public (les machines ARM64 de GitHub ne sont
gratuites que là), et chaque image est privée tant qu'on ne la rend pas publique dans
les réglages de son paquet sur GitHub.
