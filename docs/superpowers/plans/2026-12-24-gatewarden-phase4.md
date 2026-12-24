# Gatewarden phase 4 : requêtes et statistiques — plan d'implémentation

> **Exécution :** superpowers:executing-plans, tâche par tâche, tests d'abord ; une relecture indépendante de la branche à la fin.

**Goal:** retrouver n'importe quelle requête reçue par un site, comprendre pourquoi elle a échoué ou été refusée, et voir le trafic d'un coup d'œil.

**Architecture:** Caddy écrit une ligne JSON par requête sur sa sortie standard. Gatewarden la lit aussitôt, met à jour les statistiques en mémoire, puis range le détail par lots dans une base SQLite à part, `/data/logs.db`. S'il ne suit pas, il perd des détails et le dit ; il ne ralentit jamais les sites.

**Tech Stack:** rien de nouveau. Pas de moteur de recherche, pas de bibliothèque de graphiques, pas de conteneur de plus.

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md` (« Logs », « Statistiques », phase 4).

## Global Constraints

- Docker pour tout ; x86_64 et ARM64 ; AGPL-3.0.
- Tout documenté, dans le code aussi. Interface FR et EN, aucun texte en dur ; utilisable au clavier et à 375 px ; un graphique a toujours son tableau.
- Commits sans mention d'assistant ; rien n'est poussé ni publié sans l'accord de l'auteur.
- Une migration livrée ne change plus : ce lot ajoute `0008` à `gatewarden.db`. `logs.db` a ses propres migrations.
- **Un site ne ralentit ni ne tombe jamais à cause des journaux** : base lente, disque plein ou `logs.db` abîmée, le trafic passe.
- **Aucun secret enregistré** : ni corps, ni cookies, ni en-têtes d'authentification, ni valeurs des paramètres d'adresse.
- `logs.db` contient des données personnelles : droits `0600`, durée limitée, absente des sauvegardes.

## Choix de ce plan (à contester)

1. **Activé par défaut, pour tous les sites**, y compris après une mise à jour : le `CHANGELOG` le dit en premier. Sinon, le jour où l'on cherche une erreur, il n'y a rien à lire. Chaque site a trois niveaux :

   | Niveau | Ce qui est gardé |
   |---|---|
   | `full` (défaut) | chaque requête, et les statistiques |
   | `stats` | les statistiques seulement, sans adresse de visiteur |
   | `off` | rien ; Caddy n'écrit même pas la ligne. Pour un site à très fort trafic |

2. **Conservation : 30 jours ou 500 Mio**, au premier atteint, réglable. Environ 1,8 million de requêtes. Les statistiques, bien plus petites, restent 13 mois.
3. **Adresses des visiteurs entières par défaut**, car elles servent à repérer un abus. Une option efface leur fin avant l'écriture (`203.0.113.0`, réseau /48 en IPv6).
4. **Les paramètres d'adresse perdent leur valeur** : `/recherche?q=…&token=…`. On voit lesquels étaient présents, jamais leur contenu. Pas d'option pour les garder : ils portent trop souvent un jeton.
5. **La page s'appelle « Requêtes »**, pour ne pas la confondre avec « Journal », qui montre les changements des administrateurs.
6. **Pas d'index plein texte** : il coûterait la moitié de la place en plus et une écriture bien plus lente, pour une recherche déjà sous la seconde.
7. **Direct par interrogation toutes les 2 secondes**, sans connexion permanente.
8. **Le nom du site est enregistré en toutes lettres** (son premier domaine), pas son numéro : l'historique d'un site supprimé reste lisible, et une restauration ne mélange pas deux sites. Prix : renommer un site commence un nouvel historique.
9. **Les noms inconnus** (robots qui essaient l'adresse IP) sont enregistrés sous « Autres noms », à part des totaux des sites.
10. Version prévue : `v0.4.0`.

## Faits vérifiés (essais du 2026-12-24, machine d'essai)

**Caddy 2.11.9, journal d'accès sur la sortie standard, lignes décodées une à une, 32 connexions, cible vide :**

- Coût : 51 100 → 37 000 requêtes/s, aucune ligne perdue. C'est le pire cas : une cible réelle est bien plus lente que ce que mesure cet essai.
- **Un lecteur lent freine Caddy** : 3 150 requêtes/s avec 20 ms par lecture. La lecture ne doit donc jamais attendre la base.
- `log_append`, posé après chaque protection, n'apparaît que si la requête l'a franchie : on sait qui a refusé, sans deviner d'après le code. Essayé pour la connexion ; à confirmer pour CrowdSec et le WAF (tâche 1).
- `{http.transaction_id}` donne, sur un site bloquant comme en observation, la référence affichée au visiteur et connue de la page « Sécurité ».
- `Remote-User`, lu après le contrôle d'accès, donne le membre. Sur un site public il vient du visiteur : ne le lire que sur un site réservé.
- L'adresse complète est dans la ligne, y compris `/.gatewarden/auth?code=…` : les valeurs doivent être retirées avant tout stockage.

**SQLite (`modernc`), 1,5 million de requêtes fictives, cache chaud :**

| | Écriture | Place par requête |
|---|---|---|
| Un index (date) | 216 000 lignes/s | 274 octets |
| Trois index (date, site, adresse) | 23 800 lignes/s | 322 octets |
| Index plein texte (200 000 lignes) | 11 700 lignes/s | 420 octets |

- Avec le seul index de date, parcourir toute la base : 0,6 s pour un texte absent, 0,3 s pour une adresse absente. Dix premières adresses : 1 s. Effacer 50 000 lignes : 0,1 s.
- Non mesuré : disque lent (carte SD), ARM64, base hors du cache.

## Review Focus

- Pointe de trafic, base bloquée, disque plein, `logs.db` illisible ou d'une version plus récente : les sites répondent, l'administration s'ouvre, et l'interface dit ce qui manque.
- Secrets et données personnelles : jeton dans une adresse, sous une écriture inhabituelle (`?a=1;token=x`, `%3F`, `?` répété) ; site en `stats` ou `off` ; adresse masquée présente ailleurs (WAF, direct) ; contenu de la base après réglage plus strict.
- Texte hostile venu d'un visiteur (chemin, navigateur, nom d'hôte, méthode) : HTML, caractères de contrôle, inversion du sens d'écriture, ligne de 1 Mio, UTF-8 invalide, faux `Remote-User`.
- Recherche : `%`, `_`, guillemets, période vide ou inversée, passage à l'heure d'hiver, recherche rare sur une base au maximum ; pages successives pendant que de nouvelles requêtes arrivent ou que les anciennes s'effacent.
- Justesse : arrêt et redémarrage sans perte ni double compte, WebSocket de plusieurs heures, réponse interrompue, HTTP/3, requête refusée par chaque protection, somme des graphiques égale au nombre de requêtes.

---

### Tâche 1 : ce que Caddy écrit

**Files:** Create `internal/host/logging.go`, `internal/store/migrations/0008_logs.sql`, `internal/caddycfg/accesslog.go`, et tests. Modify `internal/host/{host,validate,diff}.go`, `internal/store/hosts.go`, `internal/caddycfg/{build,crowdsec}.go`, `internal/engine/engine.go`.

**Interfaces — Produces:**

- `host.Host.Log` (`log`) : `full`, `stats`, `off`. Table `log_settings` : jours, taille, adresses masquées, version.
- `engine.Engine.Stdout io.Writer` ; à `nil`, comportement actuel.
- Champs ajoutés à la ligne : `gw_site`, `gw_log`, `gw_agent`, `gw_referer`, `gw_member` (site réservé), `gw_waf`, et `gw_passed_crowdsec`, `gw_passed_access`, `gw_passed_waf`, posés seulement si la protection est active.

- [ ] **Step 1 :** `TestAccessLogConfig` : en-têtes, TLS et réponse retirés par le filtre ; site `off` absent, y compris sous un joker journalisé, et l'inverse ; le journal de CrowdSec garde exactement son contenu et son fichier d'aujourd'hui.
- [ ] **Step 2 :** `TestAccessLogLines`, vrai Caddy : requête servie, cible en panne, anonyme sur un site réservé, membre connecté, WAF bloquant et en observation (`gw_waf` = référence de la page de blocage), adresse bannie, redirection, 404, nom inconnu, `Remote-User` imité sur un site public (ignoré).
- [ ] **Step 3 :** `TestStdoutOther` : une ligne de la sortie standard qui n'est pas une requête continue vers les journaux du conteneur, masquée comme aujourd'hui.
- [ ] **Step 4 :** `TestMigrateLogs` : base en version 7 → tous les sites en `full`, rien d'autre ne change. Commit `feat: access log for every site`.

### Tâche 2 : lire et ranger les requêtes

**Files:** Create `internal/logs/{line,store,ingest,stats}.go`, `internal/logs/migrations/0001_init.sql`, et tests. Modify `cmd/gatewarden/main.go`, `internal/settings`, `internal/waf/events.go`.

**Interfaces — Produces:**

- `logs.Request{ID, At /* ms */ int64; Site, Host, IP, Method, Path, Query string; Status int; Duration /* ms */, Received, Sent int64; Proto, Agent, Referer, Member, Ref, Refused string /* "", crowdsec, access, waf */}`.
- `logs.Open(path) (*Store, error)`, `logs.New(store, Options{Now, Settings, FreeDisk}) *Service` : un `io.Writer` pour `engine.Stdout`, `Close()` qui vide la file, `Status()` → `{lost, since, paused, oldest, size}`.
- Tables : `requests` (seul index : la date), `hourly` (une ligne par heure et par site : nombre par classe de code, refus par protection, octets, durées en 6 tranches), `waf_events` (référence → règles ; seulement pour un site en `full`).

- [ ] **Step 1 :** `TestLine` : valeurs des paramètres retirées, sous toutes les écritures de la « Review Focus » ; `Referer` réduit à son origine et son chemin ; longueurs bornées (chemin 2 Kio, navigateur 300 octets) ; UTF-8 réparé. `FuzzLine` : jamais de panique, jamais une valeur de paramètre dans le résultat.
- [ ] **Step 2 :** `TestNeverBlocks` : base bloquée 10 s → `Write` rend toujours la main en moins de 10 ms, file de 10 000 requêtes, le surplus compté dans `lost`, **les statistiques restent exactes**.
- [ ] **Step 3 :** écriture par lots, 1 000 lignes ou 1 seconde. `TestShutdown` : arrêt normal sans perte ; un arrêt brutal perd 2 secondes au plus et ne compte rien deux fois (détail et statistiques dans la même transaction).
- [ ] **Step 4 :** `TestRetention` : âge, puis taille ; effacement par lots de 10 000, place rendue au disque. Moins de 512 Mio libres : les détails s'arrêtent, `paused` le dit, puis ils reprennent.
- [ ] **Step 5 :** `logs.db` illisible : mise de côté sous `logs.db.damaged` (une seule gardée), une neuve la remplace. Version plus récente : laissée intacte, journaux arrêtés. Dans les deux cas Gatewarden démarre et l'interface le dit.
- [ ] **Step 6 :** mesurer avec `TestAccessThroughput` et l'écrire dans `phase0/RESULTS.md` : `off`, `stats`, `full`. **Objectif : `full` garde au moins 60 % du débit de `off`.** Commit `feat: store requests and hourly statistics`.

### Tâche 3 : rechercher

**Files:** Create `internal/logs/search.go`, `internal/api/logs.go`, et tests. Modify `internal/api/router.go`.

**Interfaces — Produces:**

| Route | Rôle |
|---|---|
| `GET /api/requests` | filtres `site`, `ip` (adresse ou réseau), `member`, `status` (`404` ou `5xx`), `method`, `refused`, `text`, `from`, `to` ; 100 par page, `before` ou `after` = numéro |
| `GET /api/requests/{id}` | détail, avec les règles du WAF |
| `GET /api/stats` | `period` (`24h`, `7d`, `30d`, `12m`), `site` |
| `GET`, `PUT /api/logs/settings` ; `DELETE /api/logs` | réglages ; tout effacer, avec mot de passe, inscrit au journal |

- [ ] **Step 1 :** `TestSearch` : chaque filtre, seul et combiné ; `text` cherche tel quel dans le chemin, le navigateur et la provenance, `%` et `_` compris, sans tenir compte des majuscules.
- [ ] **Step 2 :** `TestSearchBudget` : au bout de 3 secondes, la réponse donne ce qui est trouvé et `next` pour continuer plus loin ; jamais d'attente sans fin. Un visiteur parti arrête sa recherche. Deux recherches à la fois au plus.
- [ ] **Step 3 :** `TestPages` : ni doublon ni trou pendant que des requêtes arrivent ou s'effacent.
- [ ] **Step 4 :** 401 sans session sur chaque route ; réglage plus strict (adresses masquées, site en `stats`) : la réponse dit que l'existant n'est pas réécrit et propose de l'effacer. Commit `feat: search requests`.

### Tâche 4 : page « Requêtes »

**Files:** Create `web/src/pages/Requests.svelte`, `web/src/components/LogSettings.svelte`, et tests. Modify `HostForm.svelte`, `Hosts.svelte`, `Security.svelte`, `Layout.svelte`, `App.svelte`, `api.ts`, locales.

- [ ] **Step 1 :** liste : heure, site, méthode et chemin, code, durée, adresse, membre ; une requête refusée dit par quoi (« Adresse bannie », « Connexion demandée », « Pare-feu »). À 375 px, chaque requête tient en deux lignes.
- [ ] **Step 2 :** filtres dans l'adresse de la page, donc partageables et conservés au retour ; cliquer sur une adresse, un code ou un site ajoute le filtre. Heures dans le fuseau du navigateur, écrit en clair.
- [ ] **Step 3 :** détail : tout ce qui est gardé, les règles du WAF et le lien vers la page « Sécurité ». Un code 502 ou 504 explique que la cible n'a pas répondu.
- [ ] **Step 4 :** « En direct » : ajoute en tête, se met en pause quand on fait défiler ou que l'onglet est caché. 200 lignes affichées au plus.
- [ ] **Step 5 :** liens vers les requêtes filtrées depuis un hôte, un événement du WAF et une adresse bannie. Fiche d'un site : niveau de journalisation. Commit `feat: requests page`.

### Tâche 5 : statistiques

**Files:** Create `web/src/pages/Stats.svelte`, `web/src/components/{BarChart,TopList}.svelte`, et tests. Modify `Dashboard.svelte`, locales.

- [ ] **Step 1 :** `TestStats` (Go) : la somme des barres égale le total ; heures sans visite à zéro ; heure courante comprise ; jours du fuseau demandé, changement d'heure compris (jour de 23 ou 25 heures).
- [ ] **Step 2 :** page « Statistiques » : requêtes par classe de code, données envoyées, refus par protection, part des réponses de plus d'une seconde ; choix du site et de la période. Graphiques SVG faits main, lisibles sans la couleur, tableau sous chacun.
- [ ] **Step 3 :** dix premiers sites, adresses, chemins, chemins en 404 et navigateurs. Hors sites, ils viennent des requêtes détaillées : la page dit depuis quand, et combien manquent s'il y en a eu trop.
- [ ] **Step 4 :** tableau de bord : requêtes et erreurs 5xx des 24 dernières heures ; avertissement si des requêtes sont perdues, les journaux en pause ou `logs.db` mise de côté. Commit `feat: traffic statistics`.

### Tâche 6 : documentation et vérification d'ensemble

**Files:** Modify `README.md`, `CHANGELOG.md`, `docs/installation.md`, `docs/developpement.md`, `docker-compose.yml`, `test/e2e/*`, `test/browser/check.mjs`, `test/upgrade/check.sh`.

- [ ] **Step 1 :** guide « Suivre le trafic » : retrouver une erreur, comprendre un refus, place occupée, ce qui est gardé et combien de temps, ce qu'il faut dire à ses visiteurs. Sauvegarde : les journaux n'y sont pas.
- [ ] **Step 2 :** E2E `TestRequests` : une requête en HTTP/1.1, 2 et 3, une refusée par chaque protection, retrouvées par la recherche ; statistiques égales ; redémarrage sans perte ; aucun paramètre, cookie ni mot de passe dans `logs.db`.
- [ ] **Step 3 :** mise à jour réelle depuis `ghcr.io/xavfmp/gatewarden:0.3.0` et restauration d'une sauvegarde 0.3.0, qui laisse `logs.db` en place. `check.sh` part désormais de la 0.3.0.
- [ ] **Step 4 :** Chromium, 1280 et 375 px, au clavier aussi ; suites complètes, contenu de l'image, deux plateformes. Commit `docs: describe requests and statistics`, puis relecture indépendante de la branche.

## À vérifier par l'auteur

Le débit sur votre site le plus chargé, en `full` puis en `stats`. La vitesse de la recherche si `/data` est sur un disque lent.

## Hors de ce plan

- Trafic des streams TCP/UDP : Caddy ne le journalise pas ligne par ligne.
- Pays des visiteurs : demande une base à télécharger et à tenir à jour, avec sa propre licence.
- Alertes par courriel ou messagerie, envoi vers syslog, Loki ou Prometheus.
- Bannir une adresse depuis la page « Requêtes » : Gatewarden n'a qu'un droit de lecture sur CrowdSec.
