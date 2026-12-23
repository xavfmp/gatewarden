# Gatewarden phase 1B : solidité, comptes et certificats — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** corriger les défauts reportés de la phase 1A, gérer les comptes d'administration, montrer l'état des certificats et obtenir des certificats `*.` par DNS-01 (Cloudflare).

**Architecture:** mêmes paquets qu'en 1A. L'état des certificats vient des fichiers que Caddy écrit sous `/data/caddy/certificates` et de ses journaux d'erreur ; le jeton DNS est en base et ne ressort jamais par l'API.

**Tech Stack:** inchangée (Go 1.27, SQLite, Caddy 2.11.9 et ses modules déjà compilés, Svelte 5, Docker).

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
- Aucun secret (mot de passe, jeton DNS) dans une réponse d'API, un journal ou l'audit.
- L'interface n'est jamais exposée par défaut ; API de Caddy sur socket Unix seulement.

## Faits vérifiés sur Caddy 2.11.9 (essai du 2026-12-23)

- Certificats : `certificates/<émetteur>/<nom>/<nom>.crt`, `*` devenant `wildcard_`.
- Échec d'obtention : ligne JSON `"logger":"tls.obtain"` (ou `tls.renew`), `"msg":"could not get certificate from issuer"`, champs `identifier` et `error`.
- DNS-01 : `issuers[].challenges.dns.provider = {"name":"cloudflare","api_token":…}` ; un jeton mal formé est refusé au chargement, et le message peut le citer.
- `"admin":{"config":{"persist":false}}` empêche Caddy de recopier la configuration sur disque.

## Review Focus

- Un nom de domaine ne doit jamais désigner un fichier hors du dossier des certificats ; `*.a.fr` retrouve bien son fichier.
- Deux administrateurs qui se suppriment en même temps : il en reste au moins un.
- `reset-password` pendant que le serveur tourne : réussit, et les sessions du compte tombent.
- Le jeton DNS n'apparaît nulle part : API, `lastError`, journaux, audit, fichiers de Caddy.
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

### Tâche 7 : DNS-01 avec Cloudflare

**Files:** Create `internal/store/migrations/0002_dns.sql`, `internal/store/dns.go`, `internal/api/dns.go` et tests, `web/src/pages/Settings.svelte`. Modify `host.go`, `validate.go`, `store/hosts.go`, `caddycfg/build.go`, `api/{service,changes}.go`, `HostForm.svelte`, locales.

**Interfaces — Produces:**
- Migration : `ALTER TABLE hosts ADD COLUMN dns_challenge INTEGER NOT NULL DEFAULT 0` ; `CREATE TABLE dns_credentials (provider TEXT PRIMARY KEY, token TEXT NOT NULL)`.
- `host.ProxyHost.DNSChallenge bool` (`dnsChallenge`).
- `caddycfg.Options.CloudflareToken string` ; les hôtes `dnsChallenge` ont leur propre politique d'émission.
- `GET /api/dns/cloudflare` → `{configured}` ; `PUT {token}` → 200 ou 422 `invalid_token` ; `DELETE` → 409 `dns_in_use` s'il sert.
- Codes : `dns_needs_acme`, `dns_not_configured` ; `wildcard_needs_dns` n'est plus renvoyé si `dnsChallenge`.

- [ ] **Step 1 :** `TestMigrateFrom1A` (base créée avec `0001` seule, hôte et domaines conservés, `.v1.bak` présent) ; validation des nouveaux codes ; `TestDNSPolicy` (politique `challenges.dns.provider`, `persist:false`) ; `TestCaddyAcceptsDNSConfig` avec un jeton factice de 40 caractères.
- [ ] **Step 2 :** `TestTokenNeverReturned` : après `PUT`, aucune réponse d'API, entrée d'audit, `lastError` ni `detail` de `config_rejected` ne contient le jeton (masqué par `•••`).
- [ ] **Step 3 :** implémenter ; changer le jeton recharge Caddy par le même chemin tout ou rien.
- [ ] **Step 4 :** tests verts, commit `feat: issue wildcard certificates with Cloudflare DNS-01`.

> Limite : sans compte Cloudflare, l'émission réelle n'est pas testable ici. La configuration est validée par Caddy ; un essai réel avec un jeton `Zone:DNS:Edit` reste à faire par l'auteur.

### Tâche 8 : documentation et vérification d'ensemble

**Files:** Modify `README.md`, `docs/installation.md`, `docs/developpement.md`.

- [ ] **Step 1 :** documenter comptes, mot de passe oublié, certificats, DNS-01 (droits du jeton, stocké en clair dans `/data`), mise à jour depuis 1A.
- [ ] **Step 2 :** `sh scripts/test.sh`, `sh test/e2e/run.sh`, `docker buildx build --platform linux/amd64,linux/arm64 .` ; les trois passent.
- [ ] **Step 3 :** commit `docs: describe accounts, certificates and DNS-01`.
