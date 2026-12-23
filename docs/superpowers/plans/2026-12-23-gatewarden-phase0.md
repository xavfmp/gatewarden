# Gatewarden phase 0 (prototype de validation) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** prouver, ou infirmer, qu'une build unique de Caddy tient les promesses du design : HTTP/3, ML-KEM, ACME, OCSP stapling, WAF, CrowdSec, streams, chargement à chaud.

**Architecture:** une image Docker de Caddy avec ses modules, et un banc de test Docker Compose (service d'exemple, Pebble, répondeur OCSP, CrowdSec). Des tests Go envoient la configuration JSON à l'API d'administration de Caddy et vérifient le comportement. Aucun code produit : le résultat est `phase0/RESULTS.md`.

**Tech Stack:** Caddy 2.11.9, xcaddy 0.4.7, coraza-caddy v2.7.1, caddy-crowdsec-bouncer v0.15.2, caddy-l4 v0.1.3, caddy-dns/cloudflare v0.2.4, CrowdSec v1.8.3, Pebble v2.10.3, Go 1.27, quic-go v0.67.0, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md`

## Global Constraints

- Tout se lance avec Docker ; aucun outil à installer sur la machine hôte en dehors de Docker.
- Images pour x86_64 et ARM64.
- Licence AGPL-3.0 ; les bibliothèques embarquées doivent être compatibles.
- Toujours documenter, y compris dans le code : commentaire de fichier, et doc comment sur chaque fonction et type, tests compris.
- TLS 1.2 minimum ; ML-KEM = `X25519MLKEM768`.
- Versions figées (jamais `latest`).
- L'API d'administration de Caddy (2019) n'est jamais publiée sur l'hôte.

**Cycle de test dans ce plan :** ce sont des tests de validation de briques tierces. « Échec attendu » veut dire que le test échoue tant que la configuration n'est pas écrite. Si un test reste en échec à cause du module lui-même, ne pas le contourner : le noter dans `RESULTS.md` avec la preuve, et marquer le test `t.Skip` avec la même explication.

**Prérequis :** l'utilisateur qui exécute doit accéder au démon Docker (`docker info` sans erreur).

## Review Focus

- WebSocket à travers le WAF : la connexion s'établit et échange dans les deux sens (tâche 4).
- Réponse en flux (SSE) à travers le WAF : le premier événement arrive sans attendre la fin (tâche 4).
- Envoi d'un fichier de 20 Mo à travers le WAF : accepté, pas un 413 surprise (tâche 4).
- Configuration invalide envoyée à chaud : refusée, l'ancienne continue de servir (tâche 6).
- Connexion WebSocket ouverte pendant un rechargement : survit au moins le délai configuré (tâche 6).

---

### Task 1 : dépôt et image Caddy

**Files:**
- Create: `LICENSE` (texte AGPL-3.0), `README.md`, `.gitignore`, `phase0/Dockerfile`, `phase0/check-image.sh`

**Interfaces:**
- Produces: image `gatewarden-caddy:phase0`, binaire `/usr/bin/caddy` avec les modules `http.handlers.waf`, `http.handlers.crowdsec`, `crowdsec`, `layer4`, `dns.providers.cloudflare`.

- [ ] **Step 1 :** `git init -b main` à la racine ; `.gitignore` exclut `phase0/certs/`.
- [ ] **Step 2 : écrire `phase0/check-image.sh`** : échoue (`set -eu`) si `docker run --rm gatewarden-caddy:phase0 caddy list-modules` ne contient pas chacun des cinq modules ci-dessus, ou si `caddy version` ne commence pas par `v2.11.9`.
- [ ] **Step 3 :** lancer `sh phase0/check-image.sh`. Attendu : FAIL, image absente.
- [ ] **Step 4 : écrire `phase0/Dockerfile`** en deux étages, `caddy:2.11.9-builder` puis `caddy:2.11.9`, avec `xcaddy build v2.11.9` et `--with` pour : `github.com/corazawaf/coraza-caddy/v2@v2.7.1`, `github.com/hslatman/caddy-crowdsec-bouncer/http@v0.15.2`, `github.com/mholt/caddy-l4@v0.1.3`, `github.com/caddy-dns/cloudflare@v0.2.4`. Compilation croisée avec `--platform=$BUILDPLATFORM` et `TARGETOS`/`TARGETARCH`.
- [ ] **Step 5 :** `docker build -t gatewarden-caddy:phase0 phase0 && sh phase0/check-image.sh`. Attendu : code 0.
- [ ] **Step 6 :** `docker buildx build --platform linux/amd64,linux/arm64 phase0`. Attendu : les deux plateformes compilent.
- [ ] **Step 7 :** relever la licence de chaque dépendance avec `go-licenses report` dans l'étage de build ; consigner le tableau et toute licence incompatible avec l'AGPL-3.0 dans `phase0/RESULTS.md` (créé ici).
- [ ] **Step 8 :** `README.md` : but du projet, statut « prototype », licence, commande de build. Commit `build: add Caddy prototype image`.

### Task 2 : banc de test, proxy, HTTP/3, ML-KEM

**Files:**
- Create: `phase0/docker-compose.yml`, `phase0/run.sh`, `phase0/upstream/main.go`, `phase0/upstream/Dockerfile`, `phase0/tests/go.mod` (module `gatewarden/phase0`), `phase0/tests/helpers_test.go`, `phase0/tests/tls_test.go`

**Interfaces:**
- Consumes: image de la tâche 1.
- Produces:
  - services Compose `caddy` (alias réseau `site.test`, `protected.test`), `upstream`, `tests` (image `golang:1.27-alpine`, IP fixe `172.30.0.10`) sur le réseau `172.30.0.0/24` ;
  - upstream sur `:8080` : `GET /` (200, corps `ok`), `POST /upload` (200, corps = nombre d'octets reçus), `GET /sse` (un événement immédiat, puis un par seconde pendant 5 s), `GET /slow` (10 morceaux sur 5 s), `GET /ws` (upgrade `101` puis écho ligne à ligne), et écho TCP brut sur `:9000` ;
  - `func baseConfig(routes []any) map[string]any` : admin `{"listen":"0.0.0.0:2019","origins":["caddy:2019"]}` (à répéter dans chaque configuration, sinon Caddy revient à localhost), serveur sur `:443`, protocoles `h1,h2,h3`, TLS `protocol_min` `tls1.2`, émetteur `internal` ;
  - `func proxyRoute(host string, handlersBefore ...any) map[string]any` ;
  - `func loadConfig(t *testing.T, cfg map[string]any) (status int, body string)` : `POST http://caddy:2019/load` ;
  - `func newClient(t *testing.T, h3 bool, tlsCfg *tls.Config) *http.Client` : ajoute la racine lue sur `http://caddy:2019/pki/ca/local`.
  - `sh phase0/run.sh [motif]` : construit, démarre, lance `go test ./... -run <motif> -v`, puis `down -v`.

- [ ] **Step 1 : écrire `tls_test.go`** :
  - `TestProxyHTTP2` : `GET https://site.test/` → 200, corps `ok`, `resp.ProtoMajor == 2`.
  - `TestProxyHTTP3` : client `http3.Transport` → 200, `resp.ProtoMajor == 3`.
  - `TestMLKEM` : `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}` → poignée réussie et `ConnectionState().CurveID == tls.X25519MLKEM768`, en HTTP/2 et HTTP/3.
  - `TestTLS11Refused` : `MaxVersion: tls.VersionTLS11` → erreur.
- [ ] **Step 2 :** `sh phase0/run.sh TLS` avec `baseConfig` renvoyant des routes vides. Attendu : FAIL.
- [ ] **Step 3 :** écrire compose, upstream, helpers. Publier sur l'hôte uniquement `8443:443/tcp` et `8443:443/udp`.
- [ ] **Step 4 :** `sh phase0/run.sh 'Proxy|MLKEM|TLS11'`. Attendu : 4 PASS.
- [ ] **Step 5 :** commit `test: validate HTTP/3 and hybrid post-quantum TLS`.

### Task 3 : ACME et OCSP stapling

Let's Encrypt a arrêté OCSP en 2025 : le stapling ne concerne que les certificats d'autorités qui publient encore un répondeur. Il se teste donc avec une autorité locale.

**Files:**
- Create: `phase0/pebble-config.json` (`httpPort` 80, `tlsPort` 443, écoute `14000`, gestion `15000`), `phase0/ocsp/Dockerfile`, `phase0/ocsp/start.sh`, `phase0/tests/cert_test.go`
- Modify: `phase0/docker-compose.yml`, `phase0/run.sh`

**Interfaces:**
- Consumes: `baseConfig`, `loadConfig`, `newClient`.
- Produces: services `pebble` (`ghcr.io/letsencrypt/pebble:2.10.3`) et `ocsp` (`openssl ocsp` sur `:8888`) ; volume `certs` contenant `pebble.minica.pem` (copié de `/test/certs/` du conteneur pebble par `run.sh`), `ca.pem`, `leaf.pem`, `leaf.key` (le certificat de `ocsp.test` porte l'URL AIA `http://ocsp:8888`).

- [ ] **Step 1 : écrire les tests** :
  - `TestACMEHTTP01` : émetteur `{"module":"acme","ca":"https://pebble:14000/dir","trusted_roots_pem_files":["/certs/pebble.minica.pem"]}` pour `site.test` ; en moins de 60 s, `GET https://site.test/` réussit avec la racine lue sur `https://pebble:15000/roots/0`.
  - `TestOCSPStapling` : certificat chargé par `load_files` pour `ocsp.test` ; en moins de 30 s, `len(ConnectionState().OCSPResponse) > 0` et la réponse indique `good`.
- [ ] **Step 2 :** `sh phase0/run.sh 'ACME|OCSP'`. Attendu : FAIL.
- [ ] **Step 3 :** écrire les services et les scripts.
- [ ] **Step 4 :** même commande. Attendu : 2 PASS.
- [ ] **Step 5 :** noter dans `RESULTS.md` que DNS-01 n'est vérifié qu'au niveau de la présence du module (pas d'identifiants). Commit `test: validate ACME issuance and OCSP stapling`.

### Task 4 : WAF Coraza

**Files:**
- Create: `phase0/tests/waf_test.go`

**Interfaces:**
- Consumes: `proxyRoute(host, handlersBefore...)`.
- Produces: `func wafHandler() map[string]any` : `{"handler":"waf","load_owasp_crs":true,"directives":...}` incluant `@coraza.conf-recommended`, `@crs-setup.conf.example`, `@owasp_crs/*.conf`, puis `SecRuleEngine On`.

- [ ] **Step 1 : écrire les tests**, `wafHandler()` renvoyant d'abord un handler vide :
  - `TestWAFBlocksInjection` : `/?q=1%27%20OR%20%271%27%3D%271` → 403.
  - `TestWAFAllowsNormal` : `/`, `/?q=bonjour%20le%20monde`, `POST` JSON `{"nom":"L'Haÿ","note":"select the best option"}` → 200.
  - `TestWAFWebSocket` : `/ws` → 101, deux aller-retours.
  - `TestWAFSSE` : premier événement reçu en moins de 1 s.
  - `TestWAFUpload20MB` : `POST /upload` 20 Mio `application/octet-stream` → 200, corps `20971520`.
- [ ] **Step 2 :** `sh phase0/run.sh WAF`. Attendu : `TestWAFBlocksInjection` FAIL.
- [ ] **Step 3 :** implémenter `wafHandler()`, en ajustant `SecRequestBodyLimit` pour l'envoi volumineux ; consigner les réglages nécessaires dans `RESULTS.md`.
- [ ] **Step 4 :** même commande. Attendu : 5 PASS (ou échecs consignés selon la règle de tête).
- [ ] **Step 5 :** commit `test: validate Coraza WAF with OWASP CRS`.

### Task 5 : CrowdSec

**Files:**
- Create: `phase0/tests/crowdsec_test.go`
- Modify: `phase0/docker-compose.yml`, `phase0/run.sh`

**Interfaces:**
- Consumes: `proxyRoute`, IP fixe du service `tests`.
- Produces: service `crowdsec` (`crowdsecurity/crowdsec:v1.8.3`, `BOUNCER_KEY_gatewarden` = clé de test fixe du compose) ; app `{"crowdsec":{"api_url":"http://crowdsec:8080","api_key":...,"ticker_interval":"1s","enable_streaming":true}}` ; handler `{"handler":"crowdsec"}`.

`run.sh` exécute ces tests en trois passes, avec `-tags` distincts : avant le bannissement, après `cscli decisions add --ip 172.30.0.10`, puis après `docker compose stop crowdsec`.

- [ ] **Step 1 : écrire les tests** : `TestCrowdSecAllowed` → 200 ; `TestCrowdSecBanned` (dans les 5 s) → 403 ; `TestCrowdSecDownFailOpen` (CrowdSec arrêté, Caddy redémarré pour vider son cache) → 200.
- [ ] **Step 2 :** `sh phase0/run.sh CrowdSec`. Attendu : `TestCrowdSecBanned` FAIL.
- [ ] **Step 3 :** écrire le service, l'app et le handler.
- [ ] **Step 4 :** même commande. Attendu : 3 PASS.
- [ ] **Step 5 :** le design prévoit une option « bloquer si indisponible » : chercher dans la source du bouncer v0.15.2 si elle existe (`enable_hard_fails`, `appsec_fail_open` couvrent peut-être d'autres cas), l'essayer, et écrire la réponse dans `RESULTS.md`. Commit `test: validate CrowdSec bouncer`.

### Task 6 : chargement à chaud et streams TCP

**Files:**
- Create: `phase0/tests/reload_test.go`, `phase0/tests/layer4_test.go`
- Modify: `phase0/docker-compose.yml`

**Interfaces:**
- Consumes: `baseConfig`, `loadConfig`, `wafHandler`.

- [ ] **Step 1 : écrire les tests** :
  - `TestReloadKeepsSlowResponse` : recharger pendant `GET /slow` → les 10 morceaux arrivent.
  - `TestReloadKeepsWebSocket` : `reverse_proxy` avec `"stream_close_delay":"30s"` ; ouvrir `/ws`, recharger une configuration différente, l'écho répond encore après 5 s.
  - `TestInvalidConfigRejected` : charger un handler `"nexistepas"` → statut 400, puis `GET /` → 200.
  - `TestLayer4TCP` : app `layer4` écoutant `:9443` vers `upstream:9000` → `ping\n` revient à l'identique.
- [ ] **Step 2 :** `sh phase0/run.sh 'Reload|Invalid|Layer4'` sans `stream_close_delay` ni app `layer4`. Attendu : `TestLayer4TCP` FAIL.
- [ ] **Step 3 :** compléter la configuration.
- [ ] **Step 4 :** même commande. Attendu : 4 PASS.
- [ ] **Step 5 :** mesurer et noter dans `RESULTS.md` ce que devient la WebSocket après 30 s (l'anti-objectif du design est « un changement ne coupe pas les connexions »). Commit `test: validate hot reload and TCP streams`.

### Task 7 : charge et verdict

**Files:**
- Create: `phase0/tests/load_test.go`
- Modify: `phase0/RESULTS.md`, `README.md`

**Interfaces:**
- Consumes: `wafHandler`, `proxyRoute`.
- Produces: `func measure(t *testing.T, rps int, d time.Duration) (p50, p99 time.Duration, errors int)`.

- [ ] **Step 1 : écrire `TestWAFOverhead`** : 200 req/s pendant 30 s, sans puis avec WAF. Échec si `errors > 0` ou si `p99_avec - p99_sans > 10ms` (seuil proposé, à discuter s'il est dépassé).
- [ ] **Step 2 :** `sh phase0/run.sh Overhead`. Noter p50, p99, mémoire (`docker stats --no-stream`) et la machine dans `RESULTS.md`.
- [ ] **Step 3 :** `sh phase0/run.sh .` sur un banc neuf. Attendu : tout PASS ou SKIP documenté.
- [ ] **Step 4 :** compléter `RESULTS.md` : un tableau « promesse du design / verdict / preuve » pour chaque point de la phase 0, les écarts au design, et une recommandation « on continue avec Caddy » ou « on revoit l'approche ».
- [ ] **Step 5 :** `README.md` : comment lancer le banc. Commit `docs: record phase 0 results`.
