# Gatewarden phase 1B : solidité, comptes et certificats — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** corriger les défauts reportés de la phase 1A, gérer les comptes d'administration, montrer l'état des certificats et obtenir des certificats `*.` par DNS-01 chez les principaux fournisseurs (dont OVH et Gandi).

**Architecture:** mêmes paquets qu'en 1A. L'état des certificats vient des fichiers que Caddy écrit sous `/data/caddy/certificates` et de ses journaux d'erreur ; les identifiants DNS sont en base et ne ressortent jamais par l'API. Un catalogue décrit les réglages de chaque fournisseur : l'interface construit ses formulaires à partir de lui.

**Tech Stack:** inchangée (Go 1.27, SQLite, Caddy 2.11.9, Svelte 5, Docker) ; 21 modules `caddy-dns` ajoutés à Cloudflare.

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md`

## Découpage de la phase 1

| Lot | Contenu |
|-----|---------|
| 1A (fait) | Hôtes proxy, comptes, interface, audit |
| **1B (ce plan)** | Défauts reportés, mots de passe et utilisateurs, état des certificats, DNS-01 |
| 1C | Redirections, hôtes 404, streams TCP/UDP, certificats importés |
| 1D | Sauvegarde et restauration dans l'interface, images publiées et versions |

## Global Constraints

- Docker pour tout (`sh scripts/test.sh`, `sh test/e2e/run.sh`) ; x86_64 et ARM64 ; licence AGPL-3.0.
- Tout documenté, dans le code aussi ; `docs/installation.md` et `docs/developpement.md` suivent chaque tâche.
- Messages de commit sans aucune mention d'assistant ; auteur = configuration git du dépôt.
- Interface FR et EN, aucun texte en dur ; chaque code d'erreur serveur est traduit (`locales.test.ts`).
- La base fait foi : si Caddy refuse, rien n'est enregistré.
- Une migration publiée ne change plus : on ajoute `0002_*.sql`, sans reconstruire la table `hosts` (la cascade effacerait les domaines).
- Aucun secret (mot de passe, identifiant DNS) dans une réponse d'API, un journal ou l'audit.
- L'interface n'est jamais exposée par défaut ; API de Caddy sur socket Unix seulement.

## Faits vérifiés sur Caddy 2.11.9 (essai du 2026-12-23)

- Certificats : `certificates/<émetteur>/<nom>/<nom>.crt`, `*` devenant `wildcard_`.
- Échec d'obtention : ligne JSON `"logger":"tls.obtain"` (ou `tls.renew`), `"msg":"could not get certificate from issuer"`, champs `identifier` et `error`.
- DNS-01 : `issuers[].challenges.dns.provider = {"name":<fournisseur>, …réglages}` ; un jeton Cloudflare mal formé est refusé au chargement, et le message peut le citer.
- Les 22 modules du tableau de la tâche 7 se compilent ensemble avec Caddy 2.11.9 et nos modules actuels ; le binaire passe de 67 à 80 Mo.
- `"admin":{"config":{"persist":false}}` empêche Caddy de recopier la configuration sur disque.

## Review Focus

- Un nom de domaine ne doit jamais désigner un fichier hors du dossier des certificats ; `*.a.fr` retrouve bien son fichier.
- Deux administrateurs qui se suppriment en même temps : il en reste au moins un.
- `reset-password` pendant que le serveur tourne : réussit, et les sessions du compte tombent.
- Aucun identifiant DNS n'apparaît dans l'API, `lastError`, les journaux, l'audit ou les fichiers de Caddy.
- Une valeur contenant `{` (que Caddy lirait comme une variable) est refusée.
- Une base 1A passe en 1B avec ses hôtes et ses domaines, et une copie `.v1.bak` existe.

---

### Tâche 1 : droits des fichiers et arrêt propre

**Files:** Modify `internal/store/store.go`, `store_test.go`, `cmd/gatewarden/main.go`, `docker-compose.yml`, `docs/installation.md`.

**Interfaces — Produces:** `store.Open` garantit 0600 sur la base, `-wal`, `-shm` et `.bak`.

- [ ] **Step 1 :** `TestFilesArePrivate` : sous umask 022, après `Open` puis une écriture, chaque fichier `gw.db*` a le mode 0600 ; une base existante en 0644 est resserrée à l'ouverture. Voir échouer.
- [ ] **Step 2 :** `syscall.Umask(0o077)` au début de `run`, et `os.Chmod` des fichiers existants dans `Open`.
- [ ] **Step 3 :** dans `main.go`, attendre la fin de `srv.Shutdown` avant de fermer Caddy et la base (canal fermé par la goroutine d'arrêt) ; `stop_grace_period: 30s` dans le compose.
- [ ] **Step 4 :** la commande de sauvegarde documentée crée l'archive en 0600 (`--entrypoint sh … -c 'umask 077; tar …'`) ; l'exécuter.
- [ ] **Step 5 :** tests verts, commit `fix: keep data files private and finish requests before stopping`.

### Tâche 2 : cookie de session et déconnexion

**Files:** Modify `internal/caddycfg/build.go`, `build_test.go`, `cmd/gatewarden/main.go`, `web/src/App.svelte`, `phase0/upstream/main.go`, `test/e2e/e2e_test.go`.

**Interfaces — Produces:** `caddycfg.Options.KeepSessionCookie bool` (vrai seulement si `GATEWARDEN_ADMIN_ALLOW_PROXY=true`).

- [ ] **Step 1 :** `TestSessionCookieNotForwarded` : par défaut, le handler de proxy remplace `Cookie` avec une expression qui retire `gw_session` et garde les autres ; absent si `KeepSessionCookie`. E2E `TestTargetNeverSeesSessionCookie` : `Cookie: a=1; gw_session=x; b=2` → la cible (nouvelle route `GET /headers`) voit `a=1` et `b=2`, pas `gw_session`.
- [ ] **Step 2 :** implémenter dans `proxy(h, o)` (`headers.request.replace.Cookie` avec `search_regexp`).
- [ ] **Step 3 :** `logout` n'affiche l'écran de connexion que si le serveur a confirmé (ou répondu `unauthorized`) ; sinon message d'erreur. Test `App.test.ts` : réseau coupé → l'application reste affichée avec `error.network`.
- [ ] **Step 4 :** tests et e2e verts, commit `fix: never forward the session cookie and report failed sign-out`.

### Tâche 3 : suppression versionnée et audit détaillé

**Files:** Modify `internal/store/hosts.go`, `internal/api/{hosts.go,changes.go,hosts_test.go}`, `web/src/pages/{Hosts,Audit}.svelte`.

**Interfaces — Produces:**
- `store.DeleteHost(tx, id int64, version int) error` (`ErrStale`, `ErrNotFound`).
- `DELETE /api/hosts/{id}?version=N`.
- `host.Diff(old, new ProxyHost) string` dans `internal/host/diff.go` : `champ: avant → après`, champs JSON, séparés par `; `.
- `change` reçoit de `mutate` un `auditInfo{Object, Detail string}`.

- [ ] **Step 1 :** `TestDeleteStaleReturns409` (version périmée ou absente → 409 `stale`, hôte conservé) ; `TestDiff` (cible et activation changées → `targetPort: 80 → 8080; enabled: true → false` ; identiques → vide) ; `TestAuditShowsWhatChanged`.
- [ ] **Step 2 :** implémenter ; l'interface envoie la version et montre le détail dans le journal.
- [ ] **Step 3 :** tests verts, commit `feat: versioned delete and detailed audit entries`.

### Tâche 4 : changer et réinitialiser un mot de passe

**Files:** Create `internal/api/password.go`, `password_test.go`, `cmd/gatewarden/reset.go`, `reset_test.go`, `web/src/pages/Account.svelte`. Modify `internal/store/users.go`, `main.go`, `Layout.svelte`, locales.

**Interfaces — Produces:**
- `store.SetPassword(tx, userID int64, hash, keepTokenHash string) error` : change l'empreinte et ferme les autres sessions.
- `POST /api/me/password {current,new}` → 200 ; 401 `invalid_credentials` ; 422 `weak_password` ; essais comptés par la même limite que la connexion.
- `gatewarden reset-password <email>` : lit le mot de passe sur l'entrée standard ; si elle est vide, en génère un et l'affiche ; `runReset(args []string, in io.Reader, out io.Writer, getenv func(string) string) error`.

- [ ] **Step 1 :** `TestChangePassword` (ancien refusé ensuite, nouveau accepté, autre session fermée, session courante gardée) ; `TestChangePasswordWrongCurrent` ; `TestResetPassword` (base ouverte par un second `Store`, sessions supprimées, compte inconnu → erreur, mot de passe court refusé) ; audit `user.password` et `user.reset` sans secret.
- [ ] **Step 2 :** implémenter ; documenter `docker compose exec gatewarden gatewarden reset-password adresse`.
- [ ] **Step 3 :** vérifier dans le conteneur, tests verts, commit `feat: change and reset passwords`.

### Tâche 5 : plusieurs administrateurs

**Files:** Create `internal/api/users.go`, `users_test.go`, `web/src/pages/Users.svelte`. Modify `internal/store/users.go`, `router.go`, `Layout.svelte`, locales.

**Interfaces — Produces:** `GET /api/users` → `[{id,email}]` ; `POST /api/users {email,password}` → 201 (409 `email_taken`) ; `DELETE /api/users/{id}` → 200 (409 `self_delete`, 409 `last_admin`). Tous les administrateurs ont les mêmes droits.

- [ ] **Step 1 :** `TestUsersCRUD` ; `TestCannotDeleteSelfOrLast` ; `TestConcurrentMutualDelete` (deux sessions se suppriment en même temps → un seul 200, un compte reste) ; `TestDeletedUserSessionDies` ; `TestUsersNeedAuth`.
- [ ] **Step 2 :** implémenter (contrôle et suppression dans la même transaction), page avec confirmation.
- [ ] **Step 3 :** tests verts, vérification dans le navigateur, commit `feat: manage administrator accounts`.

### Tâche 6 : état des certificats

**Files:** Create `internal/certs/{certs.go,certs_test.go,errors.go,errors_test.go}`, `internal/api/certificates.go` et son test, `web/src/pages/Certificates.svelte`. Modify `internal/engine/engine.go`, `main.go`, `Dashboard.svelte`, `Hosts.svelte`, `Layout.svelte`, locales, e2e.

**Interfaces — Produces:**
- `certs.Read(dir string, domain string) (Info, bool)` — `Info{NotAfter time.Time; Issuer string}` ; `domain` doit avoir passé `host.Validate`.
- `certs.Collector` : `io.Writer` qui lit les journaux de Caddy ; `Error(domain string) (msg string, at time.Time, ok bool)` ; un certificat plus récent que l'erreur l'efface.
- `engine.Engine.Logs io.Writer` : copie de la sortie de Caddy, en plus de `os.Stderr`.
- `GET /api/certificates` → `[{domain, hostId, mode, state, notAfter, issuer, error}]`, `state` ∈ `valid`, `expiring` (< 14 jours), `expired`, `pending`, `failed`.

- [ ] **Step 1 :** `TestReadCertificate` (fichier généré dans le test ; `*.a.fr` → `wildcard_.a.fr` ; absent → faux ; `../x` ne sort jamais du dossier) ; `TestCollector` (les deux lignes observées, coupées au milieu entre deux `Write`, message borné à 500 caractères) ; `TestCertificateStates` avec horloge injectée.
- [ ] **Step 2 :** implémenter. Plusieurs émetteurs pour un nom : prendre celui qui correspond au mode de l'hôte (`local` pour `internal`).
- [ ] **Step 3 :** page « Certificats », compteur au tableau de bord, marque sur l'hôte en échec. E2E `TestCertificateStatus` : hôte interne `valid` ; hôte ACME sur un nom que Pebble ne peut pas joindre → `failed` avec message.
- [ ] **Step 4 :** tests et e2e verts, commit `feat: show certificate status and expiry`.

### Tâche 7 : les fournisseurs DNS dans l'image

**Files:** Create `internal/dnsprovider/{catalog.go,catalog_test.go}`. Modify `Dockerfile`, `phase0/check-image.sh`, `docs/developpement.md`.

**Interfaces — Produces:**
- `dnsprovider.All() []Provider` ; `Provider{ID, Name string; Fields []Field}` ; `Field{Key string; Secret, Required bool; Example string}`. `ID` est le nom du module Caddy, `Key` le nom JSON du réglage, `Example` une valeur factice au format accepté.
- `dnsprovider.Check(id string, values map[string]string) []host.FieldError` : codes `invalid` (fournisseur ou clé inconnus, valeur avec `{`, plus de 4096 caractères), `required`.

Modules à ajouter (`--with github.com/caddy-dns/<id>@<version>`, versions figées, essai du 2026-12-23) et réglages à exposer :

| id | version | réglages (* = secret) |
|----|---------|------------------------|
| cloudflare | v0.2.4 (déjà là) | api_token*, zone_token* |
| ovh | v1.1.1 | endpoint, application_key, application_secret*, consumer_key* |
| gandi | v1.2.1 | bearer_token* |
| route53 | v1.6.3 | access_key_id, secret_access_key*, region, hosted_zone_id |
| digitalocean | 04bde2867106 | auth_token* |
| hetzner | v1.0.0 | auth_api_token* |
| scaleway | v0.2.2 | secret_key*, organization_id |
| infomaniak | v1.1.0 | api_token* |
| porkbun | v0.3.1 | api_key, api_secret_key* |
| namecheap | v1.0.0 | user, api_key*, client_ip |
| godaddy | v1.2.0 | api_token* |
| ionos | v1.3.0 | auth_api_token* |
| desec | v1.1.1 | token* |
| duckdns | v0.5.0 | api_token* |
| linode | v0.8.0 | api_token* |
| vultr | 55bf3e9768be | api_token* |
| netlify | v1.2.0 | personal_access_token* |
| azure | v0.7.0 | subscription_id, resource_group_name, tenant_id, client_id, client_secret* |
| googleclouddns | v1.1.0 | gcp_project, gcp_application_default* (voir tâche 8) |
| powerdns | v1.0.2 | server_url, server_id, api_token* |
| rfc2136 | v1.0.0 | server, key_name, key_alg, key* (BIND, Knot…) |
| acmedns | v0.7.0 | server_url, username, password*, subdomain |

Les noms de réglages viennent des structures des modules ; le test ci-dessous les confirme un par un.

- [ ] **Step 1 :** `TestCaddyAcceptsEveryProvider` : pour chaque entrée, une configuration avec les `Example` passe `caddy validate` (un nom de réglage faux fait échouer) ; `TestCatalog` (22 entrées, `ovh`, `gandi` présents, id uniques, au moins un champ secret et `Example` non vide) ; `TestCheck`. Voir échouer.
- [ ] **Step 2 :** ajouter les `--with`, écrire le catalogue ; `check-image.sh` attend les 22 `dns.providers.*`.
- [ ] **Step 3 :** relever les licences (compatibles AGPL-3.0, sinon retirer le module et le signaler) ; `docker buildx build --platform linux/amd64,linux/arm64 .`.
- [ ] **Step 4 :** tests verts, commit `feat: ship the main DNS providers`.

### Tâche 8 : certificats DNS-01 dans l'interface

**Files:** Create `internal/store/migrations/0002_dns.sql`, `internal/store/dns.go`, `internal/api/dns.go` et tests, `web/src/pages/DnsAccounts.svelte`, `test/e2e/dns/` (serveur DNS). Modify `host.go`, `validate.go`, `store/hosts.go`, `caddycfg/build.go`, `api/{service,changes}.go`, `HostForm.svelte`, `settings.go`, locales.

**Interfaces — Consumes:** `dnsprovider`. **Produces:**
- Migration : `CREATE TABLE dns_accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, provider TEXT NOT NULL, settings TEXT NOT NULL)` ; `ALTER TABLE hosts ADD COLUMN dns_account_id INTEGER REFERENCES dns_accounts(id)`. Plusieurs comptes possibles, y compris chez le même fournisseur.
- `host.ProxyHost.DNSAccountID *int64` (`dnsAccountId`) ; non nul = DNS-01.
- `caddycfg.Options.DNSAccounts map[int64]DNSAccount{Provider string; Settings map[string]string}` ; une politique d'émission par compte utilisé.
- `GET /api/dns/providers` → catalogue ; `GET /api/dns/accounts` → `[{id,name,provider,values (non secrets),secretsSet}]` ; `POST`, `PUT`, `DELETE` (409 `dns_in_use`). Au `PUT`, un secret laissé vide est conservé.
- Codes : `dns_needs_acme`, `name_taken`, `dns_in_use` ; `wildcard_needs_dns` seulement sans compte DNS.
- `GATEWARDEN_ACME_DNS_RESOLVERS` (facultatif) : résolveurs de la vérification de propagation.

- [ ] **Step 1 :** `TestMigrateFrom1A` (base créée avec `0001` seule, hôtes et domaines conservés, `.v1.bak` présent) ; `TestDNSPolicies` (deux comptes, deux politiques `challenges.dns.provider`, `persist:false`) ; `TestAccountsCRUD`, `TestDNSAccountInUse`.
- [ ] **Step 2 :** `TestSecretsNeverReturned` : après `POST`, aucune réponse d'API, entrée d'audit, `lastError` ni `detail` de `config_rejected` ne contient un secret (masqué par `•••`).
- [ ] **Step 3 :** implémenter ; modifier un compte recharge Caddy par le même chemin tout ou rien. `gcp_application_default` : coller le JSON dans l'interface ; il est écrit en 0600 sous `/data/dns/` et Caddy reçoit le chemin.
- [ ] **Step 4 :** E2E `TestWildcardWithDNS01` : serveur DNS local (zone `dns01.test`, mises à jour TSIG) et un Pebble qui l'interroge ; compte `rfc2136`, hôte `*.dns01.test` → certificat délivré. C'est la preuve de bout en bout de la chaîne.
- [ ] **Step 5 :** tests verts, commit `feat: issue wildcard certificates with DNS-01`.

> Limite : seule la chaîne `rfc2136` est testée en réel. Pour les autres fournisseurs, Caddy valide les réglages mais aucune émission n'est essayée faute de comptes ; l'interface et la documentation le disent. Un essai avec vos comptes OVH ou Gandi reste à faire.

### Tâche 9 : documentation et vérification d'ensemble

**Files:** Modify `README.md`, `docs/installation.md`, `docs/developpement.md`.

- [ ] **Step 1 :** documenter comptes, mot de passe oublié, certificats, DNS-01 (droits à donner au jeton chez OVH, Gandi et les autres ; identifiants en clair dans `/data` ; ajouter un fournisseur = une ligne du `Dockerfile` et une entrée du catalogue), mise à jour depuis 1A.
- [ ] **Step 2 :** `sh scripts/test.sh`, `sh test/e2e/run.sh`, `docker buildx build --platform linux/amd64,linux/arm64 .` ; les trois passent.
- [ ] **Step 3 :** commit `docs: describe accounts, certificates and DNS-01`.
