# Gatewarden phase 2 : WAF et CrowdSec par site — plan d'implémentation

**Goal:** protéger un site d'un clic, avec le pare-feu applicatif (WAF) et CrowdSec, voir ce qui est bloqué, et corriger un faux positif sans connaître la syntaxe du moteur.

**Architecture:** chaque hôte proxy porte ses réglages de sécurité ; `caddycfg` en déduit un handler `waf` propre au site et un handler `crowdsec`. Les blocages sont lus dans les journaux de Caddy, comme les échecs de certificat, et gardés en mémoire. CrowdSec est un second conteneur, facultatif, qui lit les journaux d'accès de Caddy et lui donne les adresses à bannir.

**Tech Stack:** déjà dans l'image : coraza-caddy v2.7.1 (Coraza 3.8.2, OWASP CRS 4.31), coraza-wasilibs v0.3.0, caddy-crowdsec-bouncer v0.15.2. S'ajoute l'image `crowdsecurity/crowdsec:v1.8.3` (MIT), non redistribuée.

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md` (« Interface », « Comportement en cas de panne », phase 2) ; mesures : `phase0/RESULTS.md`.

## Global Constraints

- Docker pour tout (`sh scripts/test.sh`, `sh test/e2e/run.sh`) ; x86_64 et ARM64 ; licence AGPL-3.0.
- Tout documenté, dans le code aussi ; `docs/installation.md` et `docs/developpement.md` suivent chaque tâche.
- Messages de commit sans aucune mention d'assistant ; auteur = configuration git du dépôt. Rien n'est poussé ni publié sans l'accord de l'auteur.
- Interface FR et EN, aucun texte en dur ; codes d'erreur et actions d'audit traduits (`locales.test.ts`).
- La base fait foi ; une migration livrée ne change plus : ce lot ajoute `0006`.
- Désactivé, le WAF est **absent** de la configuration du site et ne coûte rien.
- WAF ou CrowdSec en panne : le trafic passe, et un avertissement visible est affiché.
- Aucun secret dans l'API, les journaux ou l'audit : la clé CrowdSec, mais aussi ce qu'un visiteur envoie. Coraza cite dans son journal la donnée reconnue, qui peut être un mot de passe.

## Choix de ce plan (à contester)

1. **Trois états par site : désactivé (défaut), observer, bloquer.** Observer signale sans rien refuser : c'est la façon sûre de commencer sur un site existant.
2. **Une instance de WAF par réglage distinct.** Des sites réglés de la même façon en partagent une (Coraza le fait déjà).
3. **La recherche de motifs `@pm` revient à sa version Go** (voir « Faits vérifiés ») ; les expressions régulières restent accélérées.
4. **Les réponses ne sont pas analysées** (`SecResponseBodyAccess Off`) : sinon une page envoyée au fil de l'eau est retenue jusqu'à sa fin. On perd les règles qui repèrent des fuites dans les réponses.
5. **Exceptions par règle, pour un site entier**, ajoutées d'un clic depuis un blocage. Pas d'exception par chemin dans ce lot.
6. **Événements en mémoire** : les 500 derniers, perdus au redémarrage. L'historique et la recherche viennent en phase 4.
7. **CrowdSec est facultatif**, dans `docker-compose.crowdsec.yml`, comme les streams. L'embarquer dans l'image la rendrait bien plus lourde et lierait les deux mises à jour.
8. **Le service en ligne de CrowdSec est coupé par défaut.** Activé, il donne la liste communautaire d'adresses malveillantes, mais envoie à CrowdSec les adresses des attaquants repérés : c'est à l'utilisateur de choisir (`GATEWARDEN_CROWDSEC_OFFLINE=false`).
9. **Lever un bannissement passe par une commande** (`cscli`), que l'interface affiche : la clé confiée à Gatewarden ne permet que la lecture.
10. Version prévue : `v0.2.0`.

## Faits vérifiés (essais du 2026-12-24)

**Mémoire du WAF, inconnue de la phase 0 qui n'avait mesuré qu'un site :**

| Caddy, WAF chargé | Image actuelle | Sans `@pm` en WASM |
|---|---|---|
| 20 sites, réglages différents | 1,2 Gio | 128 Mio |
| Un réglage changé 40 fois | 124 Mio → **2,4 Gio, jamais rendus** | 102 → 111 Mio |
| JSON de 1 Mio | 0,35 s | 0,35 s |
| GET, p50 / p99 | 0,91 / 1,55 ms (0,22 / 0,40 sans WAF) | 0,85 / 1,63 ms |
| Attaques d'essai bloquées | 9/9 | 9/9 |

La fuite vient de `go-aho-corasick` (profil mémoire : 99 % dans wazero, dont 94 % dans `MemoryInstance.Grow`). `wasilibs.RegisterRX()` et `RegisterXSS()`, sans `RegisterPM()`, la suppriment.

- 20 sites au même réglage : 112 Mio, même avec l'image actuelle. Un rechargement sans changement du WAF est instantané ; un nouveau réglage demande 0,1 à 0,3 s.
- `tx.allowed_methods` s'écrit avec des barres : `|GET| |HEAD| |POST| |OPTIONS|`. Sans elles, tout est refusé.
- Binaire brut : ajouter `|application/octet-stream|` à `tx.allowed_request_content_type`.
- Un envoi analysé est écrit sur disque dans `/tmp` avant d'atteindre la cible, un fichier jusqu'à **deux fois** (201 Mio relevés pour 100 Mio analysés). Au-delà de `SecRequestBodyLimit`, il est refusé.
- `SecResponseBodyAccess On` (réglage recommandé) retient `text/plain` et `text/html` jusqu'à la fin de la réponse (3 s pour 3 s) ; `Off` : aucun retard.
- Journal : une ligne par règle (`[id "…"] [msg "…"] [data "…"] … [unique_id "…"]`, guillemets internes échappés), puis, **en cas de blocage seulement**, `WAF rule violation detected` avec `hostname`. En observation, aucun nom de site : une règle de phase 5 avec `logdata:'%{REQUEST_HEADERS.Host}'` le donne, mais seulement si sa condition couvre aussi les refus sans score (taille, corps illisible).
- `{http.error.message}` commence par `interruption triggered by rule` et `{http.error.id}` vaut le `unique_id` : une page de blocage peut donner une référence.
- CrowdSec absent, ou clé fausse : Caddy accepte la configuration et le trafic passe. Par la socket d'administration, `POST /crowdsec/info` donne `NumberOfActiveDecisions` et `DecisionStorePopulated`.
- **Chaque changement de configuration repart d'une liste de bannissements vide**, relue aussitôt si CrowdSec répond. S'il est en panne à ce moment, les bannissements connus sont perdus.
- API de CrowdSec avec la clé en lecture : `GET /v1/decisions?origins=crowdsec,cscli` donne la liste (`null` si vide) ; 403 si la clé est fausse ; suppression refusée (401).
- Les journaux d'accès de Caddy sont lus par la collection `crowdsecurity/caddy` (34 lignes lues, 34 comprises). Les adresses privées sont ignorées par sa liste blanche.
- Un bannissement est appliqué au relevé suivant (`ticker_interval`, 10 s mesurés avec 10 s).

## Review Focus

- Faux positif sur un site en service : l'utilisateur voit quelle règle a bloqué, l'écarte d'un clic, et le site remarche sans redémarrage ; la règle reste active sur les autres sites.
- Changer des réglages pendant des semaines : la mémoire ne grossit pas.
- Mot de passe ou jeton pris pour une attaque : il n'apparaît ni dans les journaux de Docker, ni dans l'interface, ni dans l'audit.
- Visiteur malveillant qui imite une ligne de journal dans son URL ou un champ : ni faux site, ni fausse règle, ni code exécuté dans l'interface.
- CrowdSec arrêté, clé fausse, ou variables retirées après coup : les sites répondent toujours, et l'interface le dit.
- Tous les visiteurs vus avec l'adresse de la passerelle Docker ou d'un proxy en amont : CrowdSec ne bannit personne, ou bannit tout le monde. L'interface doit prévenir.

---

### Tâche 1 : un WAF qui ne perd pas de mémoire

**Files:** Modify `caddy/wasi/plugin.go`, `Dockerfile`, `internal/engine/engine.go`, `internal/engine/engine_test.go`, `cmd/gatewarden/main.go`, `phase0/RESULTS.md`.

**Interfaces — Produces:** `engine.Engine.Env []string`, ajouté à l'environnement de Caddy.

- [ ] **Step 1 :** `TestWAFMemory` (vrai Caddy) : charger 15 configurations successives, chacune avec un `SecRuleRemoveById` différent ; la mémoire résidente du processus (`/proc/<pid>/status`, `VmRSS`) grossit de moins de 150 Mio entre la 2e et la 15e. Le voir échouer avec l'image actuelle.
- [ ] **Step 2 :** n'enregistrer que `RegisterRX()` et `RegisterXSS()`, avec la raison en commentaire ; reconstruire `gatewarden-test` ; le test passe. Repasser `sh phase0/run.sh` et `sh phase0/throughput/run.sh`, et corriger dans `RESULTS.md` les chiffres qui changent.
- [ ] **Step 3 :** `TMPDIR` de Caddy = `<DataDir>/tmp`, recréé au démarrage après son nettoyage : les envois analysés ne sont plus écrits hors de `/data`. Test : le dossier existe et l'environnement est transmis.
- [ ] **Step 4 :** commit `fix: stop the WAF from leaking memory on every change`.

### Tâche 2 : réglages de sécurité d'un hôte

**Files:** Create `internal/store/migrations/0006_security.sql`. Modify `internal/host/{host,validate,diff}.go`, `internal/store/hosts.go`, et leurs tests.

**Interfaces — Produces**, dans `host.Host` :

| Champ (JSON) | Type | Valeurs |
|---|---|---|
| `WAF` (`waf`) | `WAFMode` | `off` (défaut), `observe`, `block` |
| `WAFBodyMiB` (`wafBodyMib`) | int | 1 à 16, défaut 1 : corps hors fichiers |
| `WAFFileMiB` (`wafFileMib`) | int | 1 à 1024 (plafond de Coraza), défaut 100 : requête entière ; au moins `WAFBodyMiB` |
| `WAFMethods` (`wafMethods`) | bool | autorise `PUT`, `PATCH`, `DELETE` |
| `WAFBinary` (`wafBinary`) | bool | autorise `application/octet-stream` |
| `WAFExclusions` (`wafExclusions`) | []int | règles écartées, triées, sans doublon, 100 au plus |
| `CrowdSec` (`crowdsec`) | bool | |

- [ ] **Step 1 :** `TestValidateSecurity` : bornes ; une exception doit être dans 911100–944999, sinon code `invalid_rule` (écarter 949110 ou 901xxx désarmerait tout le WAF) ; sur une redirection ou un 404, tout revient à `off`.
- [ ] **Step 2 :** `TestMigrateSecurity` : une base en version 5 garde ses hôtes, avec `off`, 1, 100 et `crowdsec` à faux. Exceptions dans une colonne texte JSON ; ajout de colonnes seulement.
- [ ] **Step 3 :** `host.Diff` décrit chaque changement (`waf: off → block`) pour l'audit. Implémenter ; tests verts ; commit `feat: security settings on hosts`.

### Tâche 3 : le WAF dans la configuration de Caddy

**Files:** Create `internal/caddycfg/waf.go` et test. Modify `internal/caddycfg/build.go`, `test/e2e/e2e_test.go`.

**Interfaces — Produces:** `wafHandler(h host.Host) object`, inséré juste avant `reverse_proxy`, en HTTPS et en HTTP. Ordre des directives :

1. `Include @coraza.conf-recommended`, `Include @crs-setup.conf.example` ;
2. `tx.early_blocking=1` (id 900120) ; méthodes et types permis selon l'hôte ;
3. règles 1001 et 1002 de la phase 0, avec la limite de l'hôte et `setvar:tx.gw_hit=1` ;
4. `Include @owasp_crs/*.conf`, puis un `SecRuleRemoveById` par exception ;
5. règle 1003, phase 5 : `msg:'Gatewarden'`, `logdata:'%{REQUEST_HEADERS.Host}'`, dès qu'une requête est refusée ou l'aurait été ;
6. `SecRuleEngine On` ou `DetectionOnly`, `SecResponseBodyAccess Off`, `SecAuditEngine Off`, `SecRequestBodyLimit`, `SecRequestBodyLimitAction Reject`.

Rien de propre au site (nom, identifiant) dans les directives : c'est ce qui permet le partage.

- [ ] **Step 1 :** `TestWAFAbsentWhenOff` ; `TestWAFShared` : deux hôtes au même réglage donnent des directives identiques à l'octet près ; `TestWAFHandlerOrder` ; configuration acceptée par le vrai Caddy pour chaque combinaison d'options.
- [ ] **Step 2 :** page de blocage : route d'erreur limitée aux interruptions du WAF, texte brut, « Requête bloquée / Request blocked » et la référence. Une erreur 502 de la cible garde sa réponse actuelle.
- [ ] **Step 3 :** E2E `TestWAF` : injection refusée en `block` et transmise en `observe` ; `PUT` et binaire selon l'option ; JSON de 2 Mio refusé (413) puis accepté avec la limite à 3 ; exception 942100 sans effet sur l'autre site ; WebSocket ; flux `text/plain` reçu dès le premier morceau ; fichier de 20 Mio.
- [ ] **Step 4 :** commit `feat: per-site web application firewall`.

### Tâche 4 : lire les blocages

**Files:** Create `internal/caddylog/lines.go` (découpage en lignes, repris de `certs.Collector`), `internal/waf/{events,parse}.go` et tests, `internal/api/security.go` et test. Modify `internal/certs/errors.go`, `cmd/gatewarden/main.go`.

**Interfaces — Produces:**
- `waf.Event{Ref, Host, Method?, Path, IP string; At int64; Blocked bool; Rules []Rule}`, `waf.Rule{ID int; Message, Target string}`. `Path` sans les paramètres ; `Target` est le **nom** du champ visé (`ARGS:motdepasse`), jamais sa valeur. `Method` n'existe que si le journal la donne.
- `waf.NewCollector(size int, out io.Writer)` : reçoit les journaux de Caddy ; les lignes `http.handlers.waf` ne vont pas dans `out`, remplacées par une ligne par requête (référence, site, règles, sans donnée du visiteur). Les autres passent telles quelles. `Recent() []Event`, `Counts(since time.Time) (blocked, observed int)`.
- `GET /api/security/events` ; `POST /api/hosts/{id}/waf-exclusions {rule, version}` : passe par `service.change`, audit `host.waf_exclusion`.

- [ ] **Step 1 :** `TestParse` sur de vraies lignes relevées (blocage, observation, taille, corps illisible), dans `testdata/`. Règles de score (949xxx, 959xxx, 980xxx) absentes de `Rules`.
- [ ] **Step 2 :** `TestHostileLog` : `[id "999"]`, `[unique_id "FAUX"]` et un saut de ligne dans l'URL, un champ ou le nom d'hôte ne changent ni la règle, ni la référence, ni le site ; un champ `motdepasse` valant `' OR 1=1 secret-xyz` ne laisse `secret-xyz` ni dans l'événement ni dans `out`.
- [ ] **Step 3 :** `TestCollectorBounded` : 500 événements au plus ; requêtes incomplètes oubliées ; écritures concurrentes (`-race`) ; ligne trop longue ignorée.
- [ ] **Step 4 :** API : 401, 403, règle invalide, version périmée (409), exception déjà présente (sans effet). Implémenter ; commit `feat: read firewall events`.

### Tâche 5 : onglet « Sécurité » et liste des blocages

**Files:** Create `web/src/components/SecurityTab.svelte`, `web/src/pages/Security.svelte` et tests. Modify `HostForm.svelte`, `Hosts.svelte`, `App.svelte`, `Layout.svelte`, `api.ts`, locales.

- [ ] **Step 1 :** `HostForm.test.ts` : onglet absent d'une redirection ; réglages détaillés visibles seulement si le WAF est actif ; une erreur sur un champ ouvre l'onglet ; valeurs conservées après un échec.
- [ ] **Step 2 :** `Security.test.ts` : liste (date, site, adresse, chemin, règles en clair, bloqué ou observé), recherche par référence ; « Ne plus appliquer cette règle à ce site » demande confirmation, nomme la règle et le site, puis montre le résultat ; état vide explicite ; contenu hostile affiché comme du texte.
- [ ] **Step 3 :** la liste des hôtes montre la protection de chaque site. L'aide dit le coût : débit divisé par 9 à 13 sur la machine d'essai, corps limités à 1 Mio hors fichiers, espace disque pris par les gros envois.
- [ ] **Step 4 :** navigateur, à 1280 et 375 px : activer, provoquer un blocage, l'écarter, constater que la page passe. Commit `feat: security tab and firewall events page`.

### Tâche 6 : CrowdSec

**Files:** Create `docker-compose.crowdsec.yml`, `crowdsec/acquis.yaml`, `internal/caddycfg/crowdsec.go` et test, `test/crowdsec/check.sh`. Modify `internal/settings/settings.go`, `internal/caddycfg/build.go`, `cmd/gatewarden/main.go`, `test/e2e/{docker-compose.yml,run.sh,e2e_test.go}`, `.github/workflows/tests.yml`.

**Interfaces — Produces:**
- `GATEWARDEN_CROWDSEC_URL` et `GATEWARDEN_CROWDSEC_KEY` (les deux ou aucune, clé de 16 caractères au moins ; sinon erreur au démarrage) ; `GATEWARDEN_ACCESS_LOG`, défaut `/var/log/gatewarden/access.log`.
- `caddycfg.Options.CrowdSec *CrowdSec{URL, Key, LogFile string}` ; `nil` : aucun handler, même si un hôte le demande.
- Handler `crowdsec` en **premier** : une adresse bannie ne coûte ni WAF ni cible. `ticker_interval` 15 s. Journal d'accès des seuls hôtes concernés, 3 fichiers de 10 Mio, dans un volume à part : CrowdSec ne voit jamais `/data`.
- Compose : clé exigée par `${GATEWARDEN_CROWDSEC_KEY:?…}` ; service en ligne coupé sauf `GATEWARDEN_CROWDSEC_OFFLINE=false` ; aucun port publié.

- [ ] **Step 1 :** `TestSettingsCrowdSec`, `TestCrowdSecHandler` (absent sans réglage ; premier de la chaîne ; journal des seuls hôtes concernés) ; la clé passe par `Secrets.Add` et n'apparaît dans aucun journal, même si CrowdSec la refuse.
- [ ] **Step 2 :** E2E `TestCrowdSec`, en trois phases de `run.sh` : adresse libre, bannie par `cscli` (403 en moins de 30 s sur le site protégé, 200 sur l'autre), puis CrowdSec arrêté et Gatewarden redémarré (200, avec avertissement).
- [ ] **Step 3 :** `test/crowdsec/check.sh` : `docker-compose.yml` et sa surcharge, puis `cscli metrics` : toutes les lignes lues sont comprises. Télécharge la collection : lancé à la main, pas en CI. `docker compose config` de la surcharge en CI.
- [ ] **Step 4 :** commit `feat: optional CrowdSec protection`.

### Tâche 7 : état de la sécurité et avertissements

**Files:** Create `internal/crowdsec/client.go` et test. Modify `internal/engine/engine.go`, `internal/api/{security,hosts}.go`, `web/src/pages/{Security,Dashboard}.svelte`, `SecurityTab.svelte`, locales.

**Interfaces — Produces:**
- `crowdsec.Client{URL, Key}` ; `State(ctx) State` : `disabled`, `ok`, `unreachable`, `bad_key` ; `Bans(ctx) ([]Ban, error)` avec `origins=crowdsec,cscli`, 200 au plus. Délai de 3 s, réponse bornée à 1 Mio.
- `engine.Engine.CrowdSecInfo(ctx) (active int, populated bool, err error)`.
- `/api/status` ajoute `waf {protected, observed, blocked24h}` et `crowdsec {state, protected, active, populated}`, relevés au plus toutes les 15 s : le tableau de bord ne dépend jamais d'un CrowdSec lent.

- [ ] **Step 1 :** `TestClientStates` contre un serveur factice : 200, 403, refus de connexion, réponse lente, énorme ou illisible.
- [ ] **Step 2 :** avertissements, chacun testé : CrowdSec injoignable, clé refusée, **liste vide depuis le dernier changement**, hôte protégé alors que CrowdSec n'est plus réglé, et adresses de visiteurs toutes privées sur les 50 dernières requêtes ou plus (lues dans le journal d'accès).
- [ ] **Step 3 :** tableau de bord et page Sécurité : état, adresses bannies ici (adresse, raison, fin), et la commande `docker compose exec crowdsec cscli decisions delete --ip …` à copier. Sans CrowdSec réglé, l'onglet explique comment l'ajouter.
- [ ] **Step 4 :** navigateur, à 1280 et 375 px, CrowdSec en marche puis arrêté. Commit `feat: security status and warnings`.

### Tâche 8 : documentation et vérification d'ensemble

**Files:** Modify `README.md`, `CHANGELOG.md`, `docs/installation.md`, `docs/developpement.md`, `docker-compose.yml`, le design (« Comportement en cas de panne »).

- [ ] **Step 1 :** guide « Protéger un site » : commencer en observation, lire les blocages, écarter une règle, passer en blocage ; services au binaire brut (WebDAV, Nextcloud, registres). Ajouter CrowdSec : générer la clé, choisir ou non le service en ligne et ce qu'il envoie, lever un bannissement. Limites : aucune réponse analysée, mémoire et débit, adresses vues derrière un proxy en amont.
- [ ] **Step 2 :** section `0.2.0 (à venir)` du `CHANGELOG.md` ; `GATEWARDEN_VERSION` par défaut à `0.2`, **à ne fusionner dans `main` qu'au moment de publier** : sinon l'installation documentée vise une image absente.
- [ ] **Step 3 :** mise à jour réelle depuis `ghcr.io/xavfmp/gatewarden:0.1.0` : même volume, hôtes, certificats et comptes intacts, WAF désactivé partout ; une sauvegarde faite en 0.1.0 se restaure.
- [ ] **Step 4 :** `sh scripts/test.sh`, `sh test/e2e/run.sh`, `sh test/crowdsec/check.sh`, construction pour les deux plateformes ; tout passe. Commit `docs: describe the firewall and CrowdSec`, puis relecture indépendante de la branche.

## Hors de ce plan

- **Limite de débit** par visiteur, recommandée en phase 0 : elle demande un module de plus. CrowdSec couvre une partie du besoin. À traiter dans un lot à part.
- CrowdSec AppSec (protection contre des failles connues) : possible plus tard, sans remplacer le WAF.
- Exceptions par chemin, niveau de paranoïa de CRS, règles écrites à la main, listes d'accès par adresse.
- Proxy de confiance en amont (Cloudflare…) pour retrouver l'adresse du visiteur : l'avertissement de la tâche 7 signale le cas, il ne le résout pas.
- « Bloquer si indisponible » : le bouncer ne le permet pas (design).
