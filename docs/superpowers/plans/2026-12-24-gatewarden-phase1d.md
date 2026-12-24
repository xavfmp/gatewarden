# Gatewarden phase 1D : sauvegarde, restauration, images publiées et versions — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** sauvegarder et restaurer Gatewarden depuis l'interface, y compris sur une machine neuve, et l'installer à partir d'une image versionnée au lieu de le compiler.

**Architecture:** une sauvegarde est un seul fichier chiffré par phrase secrète : une copie cohérente de la base et le dossier de Caddy. Une restauration est entièrement vérifiée dans un dossier à part, puis mise en place au redémarrage du processus, base fermée. La publication est un workflow GitHub Actions déclenché par une étiquette `vX.Y.Z`.

**Tech Stack:** ajout de `filippo.io/age` v1.4.0 (BSD-3-Clause) ; `archive/tar`, `compress/gzip` et `os.Root` de Go ; GitHub Actions et GHCR.

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md` (« Réglages », « Projet publié »)

## Découpage de la phase 1

| Lot | Contenu |
|-----|---------|
| 1A, 1B, 1C (faits) | Hôtes, redirections, 404, streams, certificats, comptes, audit, DNS-01 |
| **1D (ce plan)** | Sauvegarde et restauration dans l'interface, images publiées et versions |

## Global Constraints

- Docker pour tout (`sh scripts/test.sh`, `sh test/e2e/run.sh`) ; x86_64 et ARM64 ; licence AGPL-3.0.
- Tout documenté, dans le code aussi ; `docs/installation.md` et `docs/developpement.md` suivent chaque tâche.
- Messages de commit sans aucune mention d'assistant ; auteur = configuration git du dépôt.
- Interface FR et EN, aucun texte en dur ; chaque code d'erreur et chaque action d'audit est traduit (`locales.test.ts`).
- La base fait foi ; une migration livrée ne change plus. Ce lot n'en ajoute aucune.
- Aucun secret (mot de passe, phrase secrète, identifiant DNS, clé privée) dans une réponse d'API, un journal ou l'audit. La sauvegarde elle-même en contient : elle n'existe jamais en clair hors de `/data`.
- **Rien n'est publié par ce plan** : créer le dépôt, pousser, étiqueter et rendre l'image publique restent des gestes de l'auteur, chacun avec son accord.

## Choix de ce plan (à contester)

1. **Phrase secrète obligatoire** (12 caractères au moins, règle des mots de passe). Le fichier contient toutes les clés privées et finit dans un dossier de téléchargements. Perdue, la sauvegarde est irrécupérable : l'interface le dit. Le format est celui de `age` : `age -d` l'ouvre sans Gatewarden.
2. **Mot de passe du compte redemandé** pour sauvegarder et pour restaurer : une session laissée ouverte ne suffit pas à emporter toutes les clés.
3. **La restauration remplace tout**, comptes compris, et coupe les connexions quelques secondes. L'état précédent est gardé dans `/data/before-restore` (un seul exemplaire).
4. **Restauration possible dès l'écran d'initialisation**, avec le jeton des journaux : c'est le cas de la machine perdue.
5. **Pas de sauvegarde programmée** dans l'interface, mais une commande `gatewarden backup` utilisable par `cron`.
6. Les réglages de `.env` ne sont pas dans la sauvegarde ; l'interface le rappelle.
7. Versions `0.x` : une version mineure peut demander une action, décrite dans `CHANGELOG.md`. Première version proposée : `v0.1.0`.

## Faits vérifiés (essais du 2026-12-24)

- `VACUUM INTO` copie la base pendant qu'une transaction d'écriture est ouverte, sans l'attendre et sans ses changements ; `user_version` est conservé. La copie prend les droits du processus (umask).
- Après `DELETE` puis `VACUUM` dans la copie, les sessions effacées ne se retrouvent plus dans le fichier.
- `age` par phrase secrète : 0,45 s environ, phrases accentuées acceptées ; mauvaise phrase et fichier tronqué donnent des erreurs. La troncature n'est vue **qu'en fin de lecture** : lire tout avant d'agir.
- D'après ses paramètres (scrypt N=2^18, r=8), `age` demande 256 Mio de mémoire par opération, et le lecteur accepte par défaut jusqu'à 2^22 (4 Gio) : une seule opération à la fois, et facteur plafonné à 18.
- `/data/caddy` contient `certificates`, `acme`, `pki`, mais aussi `locks`, `last_clean.json` et `instance.uuid`, à exclure.
- Caddy lie 279 modules, dont nos deux modules locaux ; les 277 autres ont un fichier de licence à leur racine dans le cache de Go. L'image actuelle n'embarque **aucun** texte de licence.
- Les runners `ubuntu-24.04-arm` sont gratuits pour les dépôts publics. L'annonce de 2025 dit qu'ils ne marchent pas dans un dépôt privé.

## Review Focus

- Coupure de courant au milieu de la mise en place : le démarrage suivant finit la restauration ; jamais une base et des certificats de deux états, ni un vieux `-wal` rejoué sur la nouvelle base.
- Fichier choisi par erreur, tronqué, venant d'une version plus récente, ou mauvaise phrase : un message distinct, et rien ne change.
- Archive malveillante (`../`, lien symbolique, fichier énorme) : refusée, rien n'est écrit hors du dossier de préparation.
- Caddy renouvelle un certificat pendant la sauvegarde : jamais un certificat et une clé dépareillés dans le fichier.
- Restaurer déconnecte tout le monde ; une ancienne session ne marche pas sur la base restaurée.
- Passer de l'image compilée sur place à l'image publiée garde le volume et les données.

---

### Tâche 1 : le fichier de sauvegarde

**Files:** Create `internal/backup/{backup,read}.go` et tests, `internal/store/copy.go`. Modify `go.mod`.

**Interfaces — Produces:**
- `(*store.Store).CopyTo(ctx, path string) error` : `VACUUM INTO`, puis sessions effacées et `VACUUM` dans la copie. `store.CheckCopy(path string) error` : `PRAGMA integrity_check`, migrations par `store.Open`, au moins un compte, puis fermeture ; `store.ErrTooNew` si le schéma est plus récent.
- `backup.Write(ctx, w io.Writer, s *store.Store, dataDir, version, passphrase string, now time.Time) error`.
- `backup.Extract(r io.Reader, passphrase, dir string) (Manifest, error)` ; `Manifest{Format int, Version string, CreatedAt int64}`, `Format` = 1. Erreurs : `ErrPassphrase`, `ErrInvalid`, `ErrTooNew`.
- Contenu : age(gzip(tar)) avec, dans l'ordre, `manifest.json`, `gatewarden.db`, `caddy/{certificates,acme,pki}/…`. Fichiers réguliers et dossiers seulement. Au plus 512 Mio une fois extrait.
- Fichiers temporaires dans `<dataDir>/tmp`, vidé au démarrage.

- [ ] **Step 1 :** `TestCopyTo` : hôtes présents, aucune session, l'empreinte d'une session absente des octets du fichier, copie en mode 0600.
- [ ] **Step 2 :** `TestRoundTrip` : écrire puis extraire rend les mêmes hôtes et les mêmes fichiers Caddy ; `locks`, `last_clean.json` et `instance.uuid` absents ; aucun nom de domaine lisible dans le fichier chiffré.
- [ ] **Step 3 :** `TestExtractRefuses` : mauvaise phrase → `ErrPassphrase` ; texte quelconque, fichier vide, fichier tronqué de 100 octets, base absente → `ErrInvalid` ; `Format` 2 → `ErrTooNew` ; entrées `../x`, `/x`, lien symbolique, plus de 512 Mio (limite réglable par le test) → `ErrInvalid`, rien hors de `dir`.
- [ ] **Step 4 :** `TestCertificatePairs` : si un `.crt` et sa `.key` ne vont pas ensemble, la paire est relue jusqu'à 3 fois à 1 s d'intervalle (délai réglable), puis la sauvegarde échoue en nommant le domaine.
- [ ] **Step 5 :** implémenter ; extraction par `os.Root` ; `SetMaxWorkFactor(18)`. Tests verts, commit `feat: encrypted backup files`.

### Tâche 2 : mise en place d'une restauration

**Files:** Create `internal/backup/restore.go` et test. Modify `cmd/gatewarden/main.go`.

**Interfaces — Consumes:** `Extract`, `store.CheckCopy`. **Produces:**
- `backup.Stage(r io.Reader, passphrase, dataDir, user string, now time.Time) error` : extrait dans `<dataDir>/restore/new`, vérifie, ajoute l'entrée d'audit `backup.restore` dans la base préparée, puis crée `restore/ready` (fsync du fichier et du dossier) en dernier. Tout échec efface `restore/`.
- `backup.Apply(dataDir string) (bool, error)`, appelé avant `store.Open` : sans `ready`, efface `restore/`. Avec, et tant que `new/gatewarden.db` existe : déplace `-wal`, `-shm`, puis la base vers `before-restore/`, et renomme la nouvelle ; de même pour `caddy/`. Efface `restore/` à la fin. `before-restore/` est vidé une seule fois, avant le premier déplacement (`ready` renommé en `swapping`).
- `api.RouterConfig.Restart func()`. `main` relance `run` dans le même processus quand il est appelé : cela ne dépend pas de la politique de redémarrage de Docker.

- [ ] **Step 1 :** `TestApplyResumes` : interrompre après chaque renommage (crochet de test), rappeler `Apply` : état final identique, ancien état complet dans `before-restore`. `TestApplyDropsUnfinished` : sans `ready`, rien ne change.
- [ ] **Step 2 :** `TestStageRefuses` : base corrompue, schéma plus récent, aucun compte → erreur, `restore/` absent. `TestStageMigrates` : une base de la version 1B est migrée pendant la préparation.
- [ ] **Step 3 :** implémenter, avec la boucle de `main` : Caddy et la base sont fermés avant de recommencer ; un signal d'arrêt pendant le redémarrage arrête bien le programme (test).
- [ ] **Step 4 :** tests verts, commit `feat: restore a backup at restart`.

### Tâche 3 : API et ligne de commande

**Files:** Create `internal/api/backup.go` et test, `cmd/gatewarden/backup.go` et test. Modify `internal/api/router.go`, `cmd/gatewarden/main.go`.

**Interfaces — Produces:**
- `POST /api/backup {password, passphrase}` → `application/octet-stream`, nom `gatewarden-AAAA-MM-JJ-HHMM.age`. L'archive est entièrement écrite dans `tmp/` avant le premier octet : un échec reste une erreur JSON.
- `POST /api/restore` (connecté) et `POST /api/setup/restore` (jeton, adresse locale, aucun compte), en `multipart/form-data`, champs texte avant `file`. 64 Mio au plus ; délai de lecture porté à 5 min pour ces routes seulement. Réponse 202, puis redémarrage.
- Codes : `invalid_credentials`, `weak_passphrase`, `backup_passphrase`, `backup_invalid`, `backup_too_new`, `backup_too_large`, `backup_busy` (409, une seule opération à la fois). Mot de passe refusé : même limitation que la connexion.
- Audit `backup.create` et `backup.restore`.
- `gatewarden backup` : phrase secrète lue sur la première ligne de l'entrée, fichier sur la sortie, messages sur la sortie d'erreur ; refuse d'écrire dans un terminal.

- [ ] **Step 1 :** `TestBackupAPI` : 401 sans session, 403 sans CSRF, mauvais mot de passe, phrase courte, fichier relisible par `Extract`, phrase absente des journaux et de l'audit.
- [ ] **Step 2 :** `TestRestoreAPI` : chaque code, `Restart` appelé une fois et seulement en cas de succès, après la réponse. `TestSetupRestore` : refusé avec un mauvais jeton, une adresse non locale, ou dès qu'un compte existe.
- [ ] **Step 3 :** `TestBackupCommand`. Implémenter le tout.
- [ ] **Step 4 :** E2E `TestBackupRestore` : sauvegarder, supprimer un hôte et en ajouter un autre, restaurer ; l'interface revient en moins de 30 s, l'ancien hôte répond en HTTPS avec **le même certificat** (numéro de série), l'autre a disparu, l'ancienne session est refusée. Puis `run.sh` restaure ce fichier sur un second conteneur vide par `/api/setup/restore`.
- [ ] **Step 5 :** tests et e2e verts, commit `feat: back up and restore through the API and command line`.

### Tâche 4 : page « Sauvegarde »

**Files:** Create `web/src/pages/Backup.svelte` et test. Modify `web/src/lib/api.ts`, `web/src/pages/Setup.svelte`, `web/src/App.svelte`, `web/src/components/Layout.svelte`, locales.

**Interfaces — Produces:** `download(path, body): Promise<{blob: Blob, name: string}>` et `upload(path, form: FormData)` dans `api.ts`, avec les mêmes `ApiError` que `api` ; route `#/backup`.

- [ ] **Step 1 :** `Backup.test.ts` : phrase saisie deux fois, différence signalée avant l'envoi ; double clic sans double demande ; erreurs sous le bon champ ; la restauration exige une confirmation qui dit ce qui est remplacé ; champs secrets vidés après usage ; avertissement si la page est en HTTP ailleurs que sur `127.0.0.1` ou `localhost`. `Setup.test.ts` : « Restaurer une sauvegarde » remplace la création du compte.
- [ ] **Step 2 :** implémenter. Pendant le redémarrage, l'écran interroge `/api/health` jusqu'à ce que l'en-tête `X-Gatewarden-Instance` change, puis renvoie à la connexion ; après 60 s, il indique la commande des journaux.
- [ ] **Step 3 :** navigateur, à 1280 et 375 px : télécharger, restaurer, et restaurer depuis l'initialisation. Commit `feat: backup page`.

### Tâche 5 : versions et licences dans l'image

**Files:** Create `internal/version/version.go`, `scripts/licences.sh`, `CHANGELOG.md`. Modify `Dockerfile`, `cmd/gatewarden/main.go`, `internal/api/auth.go`, `web/src/components/Layout.svelte`, `scripts/test.sh`, `docs/developpement.md`.

**Interfaces — Produces:**
- `version.Version` (`dev` par défaut) et `version.Source` (adresse du code, vide par défaut), fixées par `-ldflags -X` depuis les arguments de construction `VERSION` et `SOURCE_URL` ; étiquettes OCI `version`, `source`, `licenses` sur l'image finale.
- `gatewarden version` ; `/api/me` ajoute `version` et `source` ; pied de menu : version, licence AGPL-3.0 et lien vers le code (l'article 13 l'exige pour un service modifié). La version n'est pas donnée sans session.
- `/usr/share/licenses/gatewarden/` : notre `LICENSE`, et un dossier par module lié à Caddy, à Gatewarden et à l'interface (licence et `NOTICE`).

- [ ] **Step 1 :** tests : `/api/me` donne la version, `/api/health` non ; `gatewarden version` affiche la version.
- [ ] **Step 2 :** `scripts/licences.sh <binaire> <destination>` lit `go version -m`, copie `LICENSE*`, `COPYING*`, `NOTICE*`, et **échoue** si un module autre que `gatewarden.local/*` n'en a pas ; appelé dans les deux étapes de compilation.
- [ ] **Step 3 :** commit `feat: versions and licence texts in the image`.

### Tâche 6 : publication automatique

**Files:** Create `.github/workflows/{tests,release}.yml`, `docker-compose.build.yml`, `test/image/check.sh`. Modify `docker-compose.yml`, `docs/installation.md`.

- [ ] **Step 1 :** `test/image/check.sh <image> <version>` : version affichée, modules Caddy attendus (liste de `phase0/check-image.sh`), licences présentes, `/api/health` répond. Le voir échouer sur l'image actuelle, puis passer sur la nouvelle.
- [ ] **Step 2 :** `tests.yml` : à chaque poussée et demande de fusion, `scripts/test.sh` et `test/e2e/run.sh` sur `ubuntu-24.04` **et** `ubuntu-24.04-arm` : première exécution réelle en ARM64. Permissions `contents: read`.
- [ ] **Step 3 :** `release.yml` sur une étiquette `v*.*.*` : mêmes tests, puis `docker buildx build --push` pour les deux plateformes avec provenance et SBOM, étiquettes `X.Y.Z` et `X.Y` (pas de `latest`), puis `check.sh` sur l'image publiée, sur les deux architectures. `packages: write` pour ce seul travail. L'étiquette doit avoir sa section dans `CHANGELOG.md`. Seule action tierce : `actions/checkout`, figée au commit `3d3c42e5aac5ba805825da76410c181273ba90b1` (v7.0.1).
- [ ] **Step 4 :** `docker-compose.yml` utilise `ghcr.io/xavfmp/gatewarden:${GATEWARDEN_VERSION:-0.1}` ; `docker-compose.build.yml` garde la construction sur place. Vérifier que passer de l'un à l'autre conserve le volume. Tant que la première image n'est pas publiée, la documentation indique `docker-compose.build.yml`.
- [ ] **Step 5 :** contrôler les workflows avec `actionlint` en conteneur. Commit `ci: test on both architectures and publish versioned images`.

### Tâche 7 : documentation et vérification d'ensemble

**Files:** Modify `README.md`, `SECURITY.md`, `docs/installation.md`, `docs/developpement.md`.

- [ ] **Step 1 :** installation par image, mise à jour et retour en arrière (restaurer la sauvegarde d'avant : une ancienne version refuse une base plus récente) ; page Sauvegarde, exemple `cron`, `age -d`, `/data/before-restore`, contenu de `.env` à garder à part ; 256 Mio de mémoire le temps d'une sauvegarde. Procédure de publication pour l'auteur, et versions suivies dans `SECURITY.md`.
- [ ] **Step 2 :** `sh scripts/test.sh`, `sh test/e2e/run.sh`, construction pour les deux plateformes ; tout passe.
- [ ] **Step 3 :** commit `docs: describe backups, versions and published images`, puis relecture indépendante de la branche.

## Ce qui restera à faire par l'auteur

Créer le dépôt GitHub `xavfmp/gatewarden` (public, sinon pas de runner ARM64), pousser, vérifier que les tests passent, pousser l'étiquette `v0.1.0`, puis rendre l'image publique dans les réglages du paquet.

## Hors de ce plan

- Sauvegarde programmée ou envoyée ailleurs (S3, SFTP), restauration partielle.
- Avertissement de nouvelle version dans l'interface : il demanderait un appel régulier à un service externe.
- Import depuis une base NPM : le design le classe hors objectifs et laisse la question ouverte. Proposition : ne pas le mettre en phase 1 ; en faire un lot à part si le besoin se confirme.
- Deux points de l'écran « Réglages » du design, jamais planifiés : un certificat HTTPS pour l'interface elle-même et le choix manuel du thème clair ou sombre. D'ici là, sur le réseau local, phrase secrète et mots de passe passent en HTTP : la page Sauvegarde le signale hors de `127.0.0.1`.
