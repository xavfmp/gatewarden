# Gatewarden phase 1C : redirections, hôtes 404, streams et certificats importés — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** compléter ce que NPM sait faire : rediriger un domaine, fermer un domaine avec un 404, relayer un port TCP ou UDP, et utiliser son propre certificat.

**Architecture:** redirections et hôtes 404 sont des variantes (`kind`) de l'hôte existant : même table, mêmes noms uniques, mêmes certificats, même versionnage. Les streams ont leur table et l'application `layer4` de Caddy. Un certificat importé est en base et chargé par `load_pem` ; une politique de connexion par hôte le désigne.

**Tech Stack:** inchangée ; `caddy-l4` v0.1.3 est déjà dans l'image.

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md`

## Découpage de la phase 1

| Lot | Contenu |
|-----|---------|
| 1A, 1B (faits) | Hôtes proxy, comptes, audit, état des certificats, DNS-01 |
| **1C (ce plan)** | Redirections, hôtes 404, streams TCP/UDP, certificats importés |
| 1D | Sauvegarde et restauration dans l'interface, images publiées et versions |

## Global Constraints

- Docker pour tout (`sh scripts/test.sh`, `sh test/e2e/run.sh`) ; x86_64 et ARM64 ; licence AGPL-3.0.
- Tout documenté, dans le code aussi ; `docs/installation.md` et `docs/developpement.md` suivent chaque tâche.
- Messages de commit sans aucune mention d'assistant ; auteur = configuration git du dépôt.
- Interface FR et EN, aucun texte en dur ; chaque code d'erreur serveur est traduit (`locales.test.ts`).
- La base fait foi : tout changement passe par `Service.change` ; si Caddy refuse, rien n'est enregistré.
- Une migration livrée ne change plus : on ajoute des fichiers, sans reconstruire la table `hosts` (la cascade effacerait les domaines).
- Aucun secret (mot de passe, identifiant DNS, **clé privée**) dans une réponse d'API, un journal ou l'audit.
- L'interface n'est jamais exposée par défaut ; API de Caddy sur socket Unix seulement ; aucun port de stream ouvert par défaut.

## Faits vérifiés sur Caddy 2.11.9 et caddy-l4 0.1.3 (essai du 2026-12-23)

- Stream : `apps.layer4.servers.<nom> = {"listen":["tcp/:5001"],"routes":[{"handle":[{"handler":"proxy","upstreams":[{"dial":["tcp/cible:7001"]}]}]}]}` ; pareil avec `udp/`. Les deux relaient bien.
- Un changement de configuration ne coupe pas les connexions TCP d'un stream. **Supprimer un stream non plus** : les connexions ouvertes continuent, les nouvelles sont refusées.
- **Caddy accepte sans erreur** deux streams sur le même port, ou un stream sur le port d'un serveur HTTP. Un port pris par un *autre* programme fait refuser toute la configuration.
- Une cible au nom inconnu ou fermée est acceptée au chargement ; la connexion est coupée à l'usage. `{env.X}` dans une cible est accepté, donc à refuser chez nous.
- `tls.certificates.load_pem = [{"certificate","key","tags"}]` : aucune obtention n'est tentée pour un nom couvert. Un nom listé dans `automate` garde son propre certificat, même couvert par un joker importé.
- `tls_connection_policies = [{"match":{"sni":[…]},"certificate_selection":{"any_tag":["cert-1"]}}, {défaut}]` choisit entre deux certificats importés pour le même nom. Une étiquette absente donne une erreur TLS à la connexion, pas au chargement.
- Clé et certificat dépareillés : refus au chargement, sans citer la clé. La clé importée n'est écrite nulle part par Caddy.

## Review Focus

- Un même nom déclaré comme hôte proxy et comme redirection : refusé, quel que soit l'ordre.
- Une redirection vers son propre nom boucle : refusée quand c'est certain (`redirect_loop`).
- Deux streams sur le même port, ou un stream sur 80, 81 ou 443 : refusé par Gatewarden, puisque Caddy ne dit rien.
- La clé privée importée n'apparaît ni dans l'API, ni dans les journaux, ni dans l'audit.
- Remplacer un certificat par un autre qui ne couvre plus les noms de ses hôtes : refusé, rien ne change.
- Une base 1B passe en 1C : ses hôtes restent des hôtes proxy, avec leurs domaines et leur compte DNS.

---

### Tâche 1 : variantes d'hôte côté serveur

**Files:** Create `internal/store/migrations/0003_host_kinds.sql`. Modify `internal/host/{host,validate,diff}.go`, `internal/store/hosts.go`, `internal/caddycfg/build.go`, et leurs tests.

**Interfaces — Produces:**
- Colonnes : `kind TEXT NOT NULL DEFAULT 'proxy'`, `redirect_url TEXT NOT NULL DEFAULT ''`, `redirect_code INTEGER NOT NULL DEFAULT 0`, `keep_path INTEGER NOT NULL DEFAULT 0`.
- `host.Kind` : `KindProxy = "proxy"`, `KindRedirect = "redirect"`, `KindNotFound = "notfound"` ; `ProxyHost` devient `Host` avec `Kind` (`kind`), `RedirectURL` (`redirectUrl`), `RedirectCode` (`redirectCode`), `KeepPath` (`keepPath`). `kind` absent d'une requête = `proxy`.
- `Normalize` vide les champs étrangers à la variante. Codes : `invalid_url`, `redirect_loop`, `invalid` (code hors 301, 302, 307, 308).

- [ ] **Step 1 :** `TestMigrateFrom1B` (base `0001`+`0002` : hôte, domaine et compte DNS conservés, `kind` = `proxy`, `.v2.bak` présent). Voir échouer.
- [ ] **Step 2 :** `TestRedirectValidation` : accepte `https://b.fr`, `http://b.fr:8080/x` ; refuse `ftp://b.fr`, `//b.fr`, `https://u:p@b.fr`, une URL avec `{`, `}`, un retour à la ligne ou un `#` ; avec `keepPath`, refuse `?`. `redirect_loop` si l'hôte visé est l'un des noms de l'hôte, sauf si seul le port diffère. `TestKindsIgnoreTarget` : une redirection ou un 404 n'exige ni cible ni port.
- [ ] **Step 3 :** `TestRedirectRoutes` et `TestNotFoundRoutes` sur `Build` : `static_response` avec le code et `Location: <url sans / final>{http.request.uri}` si `keepPath`, l'URL seule sinon ; 404 sinon. TLS, `forceHttps`, HSTS et HTTP/3 s'appliquent comme pour un proxy. `TestCaddyAcceptsConfig` couvre les trois variantes.
- [ ] **Step 4 :** implémenter : dans `Build`, un `handler(h, o)` choisit entre `proxy`, redirection et 404 ; le reste ne change pas.
- [ ] **Step 5 :** `TestDomainTakenAcrossKinds` (API, dans les deux sens). E2E `TestRedirectHost` : `https://old.test/a%2Fb?x=1` → 301 vers `https://new.test/a%2Fb?x=1`, et `TestNotFoundHost` : certificat valide et 404.
- [ ] **Step 6 :** tests verts, commit `feat: redirection and 404 hosts`.

### Tâche 2 : redirections et hôtes 404 dans l'interface

**Files:** Modify `web/src/pages/Hosts.svelte`, `web/src/components/{HostForm,Layout}.svelte`, `web/src/App.svelte`, `web/src/lib/api.ts`, `web/src/pages/Dashboard.svelte`, locales, tests.

**Interfaces — Consumes:** `kind`, `redirectUrl`, `redirectCode`, `keepPath`. **Produces:** `Hosts` et `HostForm` prennent `kind` en propriété ; routes `#/redirects` et `#/notfound`.

- [ ] **Step 1 :** `Hosts.test.ts` : avec `kind="redirect"`, seules les redirections sont listées, avec leur destination. `HostForm.test.ts` : la fiche d'une redirection montre URL, code et « conserver le chemin », pas la cible ; celle d'un 404 montre seulement les noms ; l'onglet SSL est commun ; l'erreur `redirectUrl` s'affiche sous son champ.
- [ ] **Step 2 :** implémenter. Codes présentés en clair : « Permanente (301) » par défaut, « Temporaire (302) », et 307 / 308 « en conservant la méthode ».
- [ ] **Step 3 :** le tableau de bord compte séparément proxys, redirections et 404. Vérifier les trois pages dans le navigateur, en 1280 px et 375 px.
- [ ] **Step 4 :** tests verts, commit `feat: manage redirections and 404 hosts in the UI`.

### Tâche 3 : streams TCP et UDP côté serveur

**Files:** Create `internal/stream/{stream,stream_test}.go`, `internal/store/migrations/0004_streams.sql`, `internal/store/streams.go`, `internal/api/streams.go` et tests. Modify `internal/caddycfg/build.go`, `internal/settings/settings.go`, `internal/api/{changes,service,router}.go`.

**Interfaces — Produces:**
- Table `streams(id, name, protocol, listen_port, target_host, target_port, enabled, version, UNIQUE(protocol, listen_port))`.
- `stream.Stream{ID, Name, Protocol ("tcp"|"udp"), ListenPort, TargetHost, TargetPort, Enabled, Version}`, `Normalize`, `Validate(ports settings.PortRange) []host.FieldError` ; la règle de `targetHost` est celle des hôtes, extraite dans `host.ValidTarget(string) bool`.
- `GATEWARDEN_STREAM_PORTS` (ex. `20000-20019`, ou un seul port) → `settings.PortRange{First, Last int}`. Refusé au démarrage : syntaxe fausse, plus de 100 ports, ou plage contenant 80, 443 ou le port de l'interface. Vide : streams désactivés.
- `caddycfg.Build(hosts, streams, o)`. `GET /api/streams` → `{ports:{first,last}|null, streams:[…]}` ; `POST`, `PUT`, `DELETE ?version=N`. Codes : `port_not_open`, `port_taken`, `streams_disabled`.

- [ ] **Step 1 :** `TestStreamPorts` (réglages), `TestStreamValidation` (cible avec `{`, port hors plage, protocole inconnu), `TestStreamsConfig` (TCP et UDP, IPv6 entre crochets, stream inactif absent, pas d'application `layer4` sans stream).
- [ ] **Step 2 :** `TestStreamsAPI` : création, doublon TCP refusé (`port_taken`), même port en UDP accepté, version périmée, audit `stream.*`, refus de Caddy → base inchangée.
- [ ] **Step 3 :** implémenter. Un stream enregistré dont le port n'est plus dans la plage reste servi, pour ne pas bloquer les autres changements ; l'interface le signale.
- [ ] **Step 4 :** tests verts, commit `feat: TCP and UDP streams`.

### Tâche 4 : streams dans l'interface et dans Docker

**Files:** Create `docker-compose.streams.yml`, `web/src/pages/Streams.svelte` et test. Modify `docker-compose.yml`, `test/e2e/{docker-compose.yml,e2e_test.go}`, `phase0/upstream/main.go`, locales, `docs/installation.md`.

**Interfaces — Consumes:** `/api/streams`.

- [ ] **Step 1 :** E2E `TestTCPStream` et `TestUDPStream` contre un écho ajouté au service cible ; la connexion TCP ouverte survit à l'ajout d'un hôte.
- [ ] **Step 2 :** `docker-compose.streams.yml` publie `${GATEWARDEN_STREAM_PORTS:?}` en TCP et en UDP, et transmet la variable au conteneur : une seule valeur règle Docker et la validation. Sans ce fichier, aucun port n'est ouvert.
- [ ] **Step 3 :** `Streams.test.ts` : plage affichée dans la fiche ; streams désactivés → mode d'emploi au lieu du bouton « Ajouter » ; double clic sans doublon. Puis la page.
- [ ] **Step 4 :** la confirmation de suppression ou de désactivation dit que les connexions ouvertes continuent jusqu'à leur fin.
- [ ] **Step 5 :** documenter : activation avec `COMPOSE_FILE`, pare-feu, la cible voit l'adresse de Gatewarden et non celle du client, un stream contourne le WAF et l'authentification à venir.
- [ ] **Step 6 :** tests et e2e verts, vérification dans le navigateur, commit `feat: manage streams in the UI`.

### Tâche 5 : certificats importés côté serveur

**Files:** Create `internal/certs/pem.go` et test, `internal/store/migrations/0005_certificates.sql`, `internal/store/certificates.go`, `internal/api/customcerts.go` et test. Modify `internal/host/{host,validate,diff}.go`, `internal/store/hosts.go`, `internal/caddycfg/build.go`, `internal/api/certificates.go`.

**Interfaces — Produces:**
- Table `certificates(id, name UNIQUE, cert_pem, key_pem)` ; `ALTER TABLE hosts ADD COLUMN certificate_id INTEGER REFERENCES certificates(id)`.
- `certs.Parse(certPEM, keyPEM string) (Parsed, code string)` ; `Parsed{Names []string, Issuer string, NotBefore, NotAfter time.Time}` ; `Parsed.Covers(domain string) bool` (un joker vaut une seule étiquette ; un hôte `*.a.fr` exige `*.a.fr`). Codes : `invalid_certificate`, `invalid_key`, `key_encrypted`, `key_mismatch`, `certificate_expired`.
- `host.TLSCustom = "custom"` avec `CertificateID *int64` (`certificateId`). Codes : `certificate_required`, `certificate_mismatch`.
- `GET /api/certificates/custom` → `[{id,name,names,issuer,notAfter,hosts}]`, jamais la clé ; `POST {name,certificate,key}` ; `PUT` (certificat et clé ensemble, ou seulement le nom) ; `DELETE` → 409 `certificate_in_use`.

- [ ] **Step 1 :** `TestParse` : RSA et ECDSA, PKCS#1, PKCS#8 et SEC1, chaîne complète, clé d'un autre certificat, clé chiffrée, certificat expiré, texte quelconque, chaîne collée dans le désordre (le certificat de la clé est remis en tête). `TestCovers`.
- [ ] **Step 2 :** `TestCustomCertificateConfig` : `load_pem` étiqueté `cert-<id>` pour les seuls certificats utilisés ; une politique de connexion par hôte, noms exacts avant jokers, puis la politique par défaut ; toutes gardent `protocol_min` TLS 1.2 ; aucune politique d'émission pour ces noms ; un nom Let's Encrypt couvert par un joker importé est dans `automate`.
- [ ] **Step 3 :** `TestReplaceCertificate` : un remplaçant qui ne couvre plus un hôte → 422 `certificate_mismatch`, rien ne change ; un bon remplaçant recharge Caddy. `TestPrivateKeyNeverReturned` : réponses, audit, `lastError`, journaux.
- [ ] **Step 4 :** implémenter. `readJSON` doit accepter une chaîne et sa clé : 64 Kio pour ces deux routes seulement si sa limite actuelle est plus basse.
- [ ] **Step 5 :** `/api/certificates` tire l'échéance d'un nom `custom` de la base, avec les états `valid`, `expiring` ou `expired`. E2E `TestImportedCertificate` : un certificat créé par le test est servi en HTTP/2 et HTTP/3, puis remplacé sans redémarrage.
- [ ] **Step 6 :** tests et e2e verts, commit `feat: imported certificates`.

### Tâche 6 : certificats importés dans l'interface

**Files:** Create `web/src/components/CertificateForm.svelte` et test. Modify `web/src/pages/Certificates.svelte`, `web/src/components/HostForm.svelte`, locales.

- [ ] **Step 1 :** tests : choisir un fichier remplit le champ ; la clé n'est jamais préremplie ; en remplacement, le nom seul peut changer ; l'erreur `key_mismatch` s'affiche sous la clé. Dans la fiche d'hôte, le mode « Certificat importé » propose la liste, avec échéance.
- [ ] **Step 2 :** implémenter. Fichiers lus dans le navigateur et envoyés comme du texte. La page Certificats rappelle qu'un certificat importé n'est **pas renouvelé** par Gatewarden.
- [ ] **Step 3 :** tests verts, vérification dans le navigateur, commit `feat: import certificates in the UI`.

### Tâche 7 : documentation et vérification d'ensemble

**Files:** Modify `README.md`, `docs/installation.md`, `docs/developpement.md`.

- [ ] **Step 1 :** documenter les quatre fonctions, la mise à jour depuis 1B, les clés privées en clair dans `/data` ; retirer des limites ce qui est livré ; ajouter le tampon UDP de l'hôte pour HTTP/3 (`net.core.rmem_max`).
- [ ] **Step 2 :** `sh scripts/test.sh`, `sh test/e2e/run.sh`, `docker buildx build --platform linux/amd64,linux/arm64 .` ; les trois passent.
- [ ] **Step 3 :** commit `docs: describe redirections, streams and imported certificates`, puis relecture indépendante de la branche.

## Hors de ce plan

- Streams : TLS terminé par Gatewarden, choix de la cible selon le nom (SNI), protocole PROXY pour transmettre l'adresse du client, plages de ports.
- Redirections par chemin à l'intérieur d'un hôte proxy.
- Import depuis une base NPM : question toujours ouverte dans le design.
