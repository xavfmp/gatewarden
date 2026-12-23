# Gatewarden phase 1A (socle : hôtes proxy de bout en bout) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `docker compose up`, créer son compte, ajouter un domaine dans l'interface web, et le site est servi en HTTPS (HTTP/2 et HTTP/3) avec son certificat.

**Architecture:** un conteneur unique. Le binaire Go `gatewarden` détient la base SQLite (source de vérité), lance Caddy, lui envoie une configuration JSON régénérée en entier par une socket Unix, et sert l'API et l'interface web.

**Tech Stack:** Go 1.27.5, `net/http` (routage de la bibliothèque standard), `modernc.org/sqlite` v1.64.0 (sans cgo), `golang.org/x/crypto` v0.62.0 (argon2id), Svelte 5.63.0, Vite 8.4.5, Vitest 5.1.2, TypeScript 5.9 (la 7 n'est pas vérifiée avec les outils Svelte), Node 26, Caddy 2.11.9 (build de la phase 0).

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md` ; acquis de la phase 0 : `phase0/RESULTS.md`.

## Périmètre

La phase 1 du design est découpée en deux plans. **1A (celui-ci)** : hôtes proxy, certificats automatiques, premier compte, audit, interface. **1B (à écrire ensuite)** : redirections, hôtes 404, streams, certificats personnalisés, DNS-01, liste des échéances, gestion des utilisateurs, sauvegarde/restauration depuis l'interface, publication des images. WAF, CrowdSec : phase 2. Pas d'import NPM en phase 1.

## Global Constraints

- Tout se construit, se teste et s'exécute avec Docker.
- Images x86_64 et ARM64.
- Licence AGPL-3.0 ; dépendances compatibles.
- Toujours documenter, y compris dans le code : commentaire de paquet, doc comment sur chaque type et fonction, tests compris ; documentation utilisateur et développeur à jour à chaque tâche.
- Messages de commit sans aucune mention d'un assistant ; auteur : la configuration git du dépôt.
- Interface d'administration (port 81) jamais exposée par défaut hors de la machine ou du réseau local.
- L'API d'administration de Caddy n'écoute que sur une socket Unix.
- Aucun mot de passe par défaut.
- Interface en français et en anglais : aucun texte affiché écrit en dur dans les composants.
- TLS 1.2 minimum ; HTTP/1.1, 2 et 3.
- `stream_close_delay` 24 h et `max_idle_conns_per_host` 256 sur chaque `reverse_proxy`.
- La base est la source de vérité ; si Caddy refuse une configuration, la base n'est pas modifiée et l'ancienne reste active.

## Review Focus

- Domaine déjà utilisé par un autre hôte, ou saisi avec majuscules/espaces/point final : refusé ou normalisé, jamais deux routes pour un même nom (tâche 3).
- Cible injoignable : le site répond 502 et l'hôte reste modifiable (tâche 7).
- Redémarrage du conteneur : tous les hôtes reviennent sans action (tâche 5).
- Deux modifications en même temps : aucune n'écrase silencieusement l'autre dans Caddy (tâche 7).
- Base d'une version plus récente que le binaire : refus de démarrer, base intacte (tâche 2).

## File Structure

```
go.mod                         module gatewarden
cmd/gatewarden/main.go         démarrage et arrêt
internal/settings/             réglages lus de l'environnement
internal/store/                SQLite, migrations, hôtes, comptes, sessions, audit
internal/host/                 modèle ProxyHost et validation
internal/caddycfg/             base -> JSON Caddy (fonction pure)
internal/engine/               lancement de Caddy et chargement
internal/auth/                 mots de passe, sessions, initialisation
internal/api/                  HTTP : routes, middlewares, service d'application
web/                           interface Svelte ; web/embed.go expose dist/
Dockerfile, docker-compose.yml
test/e2e/                      banc de bout en bout (Compose)
scripts/test.sh                tests Go et web dans des conteneurs
```

---

### Task 1 : squelette exécutable

**Files:** Create `go.mod`, `cmd/gatewarden/main.go`, `internal/settings/settings.go` (+ test), `internal/api/health.go` (+ test), `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `scripts/test.sh` ; Modify `README.md`, `.gitignore`.

**Interfaces — Produces:**
- `settings.Settings{DataDir, AdminAddr, CaddyBin, CaddySocket, ACMEEmail, ACMECA, ACMECARoot string}` ; `settings.Load(getenv func(string) string) (Settings, error)`. Variables `GATEWARDEN_*` ; défauts `/data`, `:81`, `/usr/bin/caddy`, `/run/gatewarden/caddy.sock`, autres vides.
- `GET /api/health` → 200 `{"status":"ok"}`.

- [ ] **Step 1 :** tests `TestLoadDefaults`, `TestLoadRejectsBadACMEURL` (`GATEWARDEN_ACME_CA=ftp://x` → erreur), `TestHealth`.
- [ ] **Step 2 :** `sh scripts/test.sh go` (conteneur `golang:1.27-alpine`, `gofmt -l`, `go vet`, `go test ./...`). Attendu : FAIL.
- [ ] **Step 3 :** implémenter. `Dockerfile` en étages : build Caddy (reprise de `phase0/Dockerfile` et `phase0/wasi/`, déplacés vers `caddy/`, le banc de la phase 0 adapté au nouveau chemin), build Go (`CGO_ENABLED=0`, compilation croisée), image finale `caddy:2.11.9`. `docker-compose.yml` : ports `80:80`, `443:443`, `443:443/udp`, `"${GATEWARDEN_ADMIN_BIND:-127.0.0.1}:81:81"`, volume `/data`.
- [ ] **Step 4 :** `sh scripts/test.sh go` PASS ; `docker compose up -d --build` puis `curl -s 127.0.0.1:81/api/health` → `{"status":"ok"}` ; `sh phase0/run.sh` PASS.
- [ ] **Step 5 :** README (installer, tester), commit `feat: add runnable Gatewarden skeleton`.

### Task 2 : base et migrations

**Files:** Create `internal/store/{store.go,migrate.go,migrations/0001_init.sql,store_test.go}`.

**Interfaces — Produces:** `store.Open(path string) (*Store, error)` ; `(*Store).Close()` ; `(*Store).Tx(ctx, func(*sql.Tx) error) error`. Version du schéma dans `PRAGMA user_version`. Tables : `hosts`, `host_domains(domain TEXT PRIMARY KEY, host_id)`, `users(email UNIQUE)`, `sessions(token_hash PRIMARY KEY, user_id, csrf, expires_at)`, `audit(at, user_email, action, object, detail)`.

- [ ] **Step 1 :** tests `TestOpenCreatesSchema` (version 1) ; `TestReopenKeepsData` ; `TestMigrationBacksUpFirst` (migrations injectées 1 puis 2 : un fichier `<base>.v1.bak` lisible existe) ; `TestRefusesNewerSchema` (`user_version=99` → erreur, fichier inchangé) ; `TestFailedMigrationLeavesVersion`.
- [ ] **Step 2 :** FAIL attendu. **Step 3 :** implémenter (WAL, `foreign_keys=ON`, une transaction par migration, sauvegarde par `VACUUM INTO`, liste de migrations en `embed.FS`). **Step 4 :** PASS. **Step 5 :** commit `feat: add SQLite store with migrations`.

### Task 3 : modèle d'hôte et validation

**Files:** Create `internal/host/{host.go,validate.go,validate_test.go}`, `internal/store/{hosts.go,hosts_test.go}`.

**Interfaces — Produces:**
```go
type TLSMode string // "none", "acme", "internal"
type ProxyHost struct {
  ID int64; Domains []string; Scheme string /* http|https */; TargetHost string; TargetPort int
  TLS TLSMode; ForceHTTPS, HSTS, HTTP3, SkipTargetVerify, Enabled bool; Version int
}
func (h *ProxyHost) Normalize()
func (h ProxyHost) Validate() []FieldError // FieldError{Field, Code string} ; Code = clé de traduction
```
`store`: `ListHosts(ctx)`, `GetHost(ctx,id)`, `CreateHost(tx,*ProxyHost)`, `UpdateHost(tx,*ProxyHost)`, `DeleteHost(tx,id)` ; erreurs `ErrNotFound`, `ErrDomainTaken`, `ErrStale` (Version périmée).

- [ ] **Step 1 :** tests de table : `" Exemple.FR. "` → `exemple.fr` ; refus de domaine vide, `a b.fr`, `http://x.fr`, `x.fr:80`, port 0 et 65536, cible vide ou contenant `/`, `ForceHTTPS` ou `HSTS` avec `TLS=none`, wildcard avec `acme` (DNS-01 en 1B), doublon dans la liste ; `TestDomainTaken` ; `TestStaleUpdate`.
- [ ] **Step 2 :** FAIL. **Step 3 :** implémenter (noms internationaux convertis en punycode avec `golang.org/x/net/idna`). **Step 4 :** PASS. **Step 5 :** commit `feat: add proxy host model`.

### Task 4 : génération de la configuration Caddy

**Files:** Create `internal/caddycfg/{build.go,build_test.go}`.

**Interfaces — Consumes:** `host.ProxyHost`. **Produces:** `caddycfg.Build(hosts []host.ProxyHost, o Options) ([]byte, error)` avec `Options{AdminSocket, DataDir, ACMEEmail, ACMECA, ACMECARoot string}`.

Règles : admin `unix/<socket>` ; stockage des certificats sous `<DataDir>/caddy` ; `pki.certificate_authorities.local.install_trust=false` ; serveur `https` `:443` (protocoles `h1,h2`, plus `h3` — réglage par serveur dans Caddy : `h3` est actif si au moins un hôte le demande, et l'en-tête `Alt-Svc` est retiré des réponses des hôtes qui ne le veulent pas) ; serveur `http` `:80` avec, par hôte, redirection 308 si `ForceHTTPS`, proxy si `TLS=none`, et 404 pour les noms inconnus ; `automatic_https.disable_redirects=true` ; politique TLS `protocol_min=tls1.2` ; une politique d'émission par mode (`acme`, `internal`) ; HSTS `max-age=31536000` ; `transport.tls` si `Scheme=https`, `insecure_skip_verify` si `SkipTargetVerify` ; hôtes désactivés absents. Sortie déterministe.

- [ ] **Step 1 :** tests : `TestEmpty`, `TestProxyDefaults` (`stream_close_delay` `24h`, `max_idle_conns_per_host` 256, `tls1.2`), `TestPlainHTTPHost` (absent de `https` et des politiques TLS), `TestForceHTTPS`, `TestHSTS`, `TestHTTPSTarget`, `TestDisabledHostAbsent`, `TestDeterministic`, et `TestCaddyAcceptsConfig` : la sortie d'un jeu complet passe `caddy validate` (exécuté par `scripts/test.sh go` dans l'image contenant le binaire).
- [ ] **Step 2 :** FAIL. **Step 3 :** implémenter avec des structures typées. **Step 4 :** PASS. **Step 5 :** commit `feat: generate Caddy configuration from hosts`.

### Task 5 : moteur

**Files:** Create `internal/engine/{engine.go,engine_test.go}` ; Modify `cmd/gatewarden/main.go`.

**Interfaces — Produces:** `engine.New(bin, socket string) *Engine` ; `Start(ctx, initial []byte) error` ; `Apply(ctx, cfg []byte) error` (erreur `*engine.RejectedError{Message}` si refus) ; `Running() bool` ; `Done() <-chan struct{}` ; `Stop(ctx)`.

- [ ] **Step 1 :** tests avec le vrai binaire : `TestStartAndApply`, `TestRejectedKeepsPrevious`, `TestDoneOnCrash` (processus tué → `Done` fermé), `TestStaleSocket` (fichier de socket restant d'un arrêt brutal → démarre).
- [ ] **Step 2 :** FAIL. **Step 3 :** implémenter ; `main` reconstruit la configuration depuis la base au démarrage, et s'arrête avec un code non nul si Caddy meurt (Docker relance). Si la configuration enregistrée est refusée au démarrage, l'interface démarre quand même et affiche l'erreur. **Step 4 :** PASS, puis `docker compose restart` : les hôtes insérés en base reviennent. **Step 5 :** commit `feat: supervise Caddy and apply configuration`.

### Task 6 : comptes et sessions

**Files:** Create `internal/auth/{password.go,session.go,setup.go,auth_test.go}`, `internal/api/{router.go,auth.go,auth_test.go}`, `internal/store/{users.go,audit.go}`.

**Interfaces — Produces:** `GET /api/setup` → `{"needed":bool}` ; `POST /api/setup {token,email,password}` ; `POST /api/login` ; `POST /api/logout` ; `GET /api/me` → `{email, csrf}`. Cookie `gw_session` HttpOnly, SameSite=Strict, 12 h. Toute méthode autre que GET exige l'en-tête `X-CSRF-Token` (sauf setup et login, qui exigent `Content-Type: application/json`). Middleware `RequireUser`.

Décisions : mot de passe d'au moins 12 caractères, argon2id (64 Mio, 3 passes) ; l'initialisation exige un **jeton à usage unique affiché dans les journaux du conteneur** (`docker compose logs`), en plus d'une adresse privée ou locale — derrière Docker, l'adresse vue peut être celle de la passerelle, elle ne suffit donc pas ; `X-Forwarded-For` ignoré ; 5 échecs de connexion par adresse en 15 min → 429.

- [ ] **Step 1 :** tests `TestSetupOnce` (second appel → 409), `TestSetupRequiresToken`, `TestSetupRefusesPublicAddress`, `TestShortPassword`, `TestLoginAndMe`, `TestWrongPasswordSameMessageAsUnknownUser`, `TestLoginThrottle`, `TestCSRFRequired`, `TestExpiredSession`.
- [ ] **Step 2 :** FAIL. **Step 3 :** implémenter ; audit des connexions et de la création de compte. **Step 4 :** PASS. **Step 5 :** commit `feat: add first-run setup and sessions`.

### Task 7 : API des hôtes et audit

**Files:** Create `internal/api/{hosts.go,service.go,status.go,hosts_test.go}`.

**Interfaces — Consumes:** `store`, `caddycfg.Build`, `engine.Apply`, `RequireUser`. **Produces:** `GET/POST /api/hosts`, `GET/PUT/DELETE /api/hosts/{id}`, `GET /api/audit?limit=`, `GET /api/status` → `{caddy: bool, lastError: string}`. Erreurs : `{"error":code,"fields":[{field,code}],"detail":string}` ; 422 validation, 409 `domain_taken` ou `stale`, 422 `config_rejected` avec le message de Caddy.

Une écriture = verrou unique, transaction : écrire, relire tous les hôtes, construire, `Apply`, journaliser, valider. Si `Apply` échoue : annulation. Si la validation de la transaction échoue après `Apply` : réappliquer la configuration de la base.

- [ ] **Step 1 :** tests avec un faux moteur : CRUD ; `TestRejectedConfigNotSaved` ; `TestConcurrentCreatesBothApplied` (la dernière configuration reçue contient les deux hôtes) ; `TestStaleReturns409` ; `TestAuditRecordsWhoAndWhat` ; `TestRequiresAuth`.
- [ ] **Step 2 :** FAIL. **Step 3 :** implémenter. **Step 4 :** PASS. **Step 5 :** commit `feat: add proxy host API with audit`.

### Task 8 : interface web

**Files:** Create `web/{package.json,package-lock.json,vite.config.ts,tsconfig.json,index.html,embed.go}`, `web/src/{main.ts,App.svelte,app.css}`, `web/src/lib/{api.ts,i18n.ts,router.ts}`, `web/src/lib/locales/{fr,en}.json`, `web/src/pages/{Setup,Login,Dashboard,Hosts,Audit}.svelte`, `web/src/components/{Layout,HostForm,ConfirmDialog}.svelte`, tests `web/src/**/*.test.ts` ; Modify `Dockerfile` (étage `node:26-alpine`, `npm ci`), `scripts/test.sh` (cible `web`), `internal/api/router.go` (service des fichiers, repli sur `index.html`).

**Interfaces — Consumes:** l'API des tâches 6 et 7. **Produces:** `t(key: string, params?) : string` ; langue du navigateur, choix mémorisé.

Écrans (charger la compétence frontend-design si disponible) : barre latérale à la NPM ; tableau de bord (nombre d'hôtes, état de Caddy, dernière erreur) ; liste avec recherche, domaines, cible, certificat, état, bouton « Ajouter » ; fiche à onglets *Détails* et *SSL* (les onglets *Sécurité* et *Avancé* arrivent avec leurs fonctions) ; mention de la coupure des WebSocket après 24 h ; thème clair/sombre suivant le système ; consultation utilisable à 375 px. Aucune ressource externe.

- [ ] **Step 1 :** tests Vitest : `locales.test.ts` (fr et en ont exactement les mêmes clés ; chaque code d'erreur de l'API a une traduction), `HostForm.test.ts` (erreur de champ affichée sous le champ ; `config_rejected` affiche le détail ; saisie conservée après erreur), `api.test.ts` (envoie `X-CSRF-Token` ; 401 → connexion).
- [ ] **Step 2 :** `sh scripts/test.sh web`. FAIL. **Step 3 :** implémenter. **Step 4 :** PASS et `svelte-check` sans erreur.
- [ ] **Step 5 :** vérifier à l'écran dans le navigateur intégré, sur `127.0.0.1:81` : initialisation, ajout d'un hôte, erreur, thème sombre, largeur 375 px. Commit `feat: add web interface for proxy hosts`.

### Task 9 : bout en bout, ACME et documentation

**Files:** Create `test/e2e/{docker-compose.yml,pebble-config.json,run.sh,e2e_test.go,go.mod}`, `docs/{installation.md,developpement.md}`, `SECURITY.md` ; Modify `README.md`.

**Interfaces — Consumes:** toute l'API publique ; upstream de `phase0/upstream`.

- [ ] **Step 1 :** tests, uniquement par l'API et le réseau : `TestSetupThenHostInternalTLS` (HTTP/2 et HTTP/3, 200), `TestACMEHost` (Pebble), `TestForceHTTPS`, `TestUnreachableTarget` (502, puis correction → 200), `TestRestartRestoresHosts`, `TestAdminNotOnProxyPorts` (`:80`/`:443` ne servent jamais l'interface), `TestCaddyAdminNotOnNetwork` (connexion à `:2019` refusée).
- [ ] **Step 2 :** `sh test/e2e/run.sh`. Les échecs restants désignent ce qu'il faut corriger. **Step 3 :** corriger, avec un test unitaire pour chaque défaut. **Step 4 :** PASS ; `docker buildx build --platform linux/amd64,linux/arm64 .` ; relevé des licences Go et npm sans incompatibilité.
- [ ] **Step 5 :** documentation (installation, sauvegarde du volume `/data`, exposition du port 81, limites connues, signalement des failles à contact@xj1.fr). Commit `test: add end-to-end suite and documentation`.
