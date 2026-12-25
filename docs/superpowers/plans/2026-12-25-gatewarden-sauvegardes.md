# Gatewarden 0.8.0 : sauvegardes automatiques — plan d'implémentation

> **Exécution :** superpowers:executing-plans, tâche par tâche, tests d'abord ; une relecture indépendante de la branche à la fin.

**Goal:** qu'une sauvegarde chiffrée, vérifiée et rangée hors de la machine existe chaque jour sans que personne n'y pense, et qu'une alerte parte si ce n'est plus le cas.

**Architecture:** `internal/autobackup` décide quand sauvegarder, appelle `backup.Write`, relit le résultat, puis le confie à des **destinations** (dossier, SFTP, S3, WebDAV) derrière une même interface. Le tri des anciennes est une fonction pure. L'état (dernière réussite) est lu par une sonde de `internal/alert`.

**Tech Stack:** bibliothèque standard de Go ; la signature S3 (SigV4) est écrite ici. Une dépendance de plus, `github.com/pkg/sftp` (BSD-2), sur `golang.org/x/crypto/ssh`, déjà là. OpenSSH, MinIO et un serveur WebDAV dans les essais seulement.

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md` ne prévoit que la sauvegarde à la demande : « Choix de ce plan » en tient lieu. Demandé par l'auteur le 2026-12-25.

## Global Constraints

- Docker pour tout ; x86_64 et ARM64 ; AGPL-3.0.
- Tout documenté, dans le code aussi. Interface et messages en FR et EN ; administration pour ordinateur, 1024 px et plus, utilisable au clavier.
- Commits sans mention d'assistant ; rien n'est poussé ni publié sans l'accord de l'auteur.
- Une migration livrée ne change plus : ce lot ajoute `0012`.
- **Le format des fichiers ne change pas** : une sauvegarde automatique se restaure comme une autre, et s'ouvre avec `age` sans Gatewarden.
- **Rien n'est effacé avant une réussite vérifiée**, et jamais la plus récente bonne sauvegarde.
- **Seuls les fichiers écrits par cette installation peuvent être effacés.**
- Phrase secrète, clés et mots de passe ne sortent ni de l'API, ni des journaux, ni du journal des changements.
- Sans réglage, rien ne change : aucun fichier, aucune connexion.

## Choix de ce plan (à contester)

1. **La phrase secrète est enregistrée dans `/data`**, en clair comme le reste. Elle protège les copies une fois sorties de la machine, pas la machine elle-même : qui lit `/data` a déjà tout. C'est ce que fait déjà `phrase.txt` avec `cron`. Elle n'est jamais réaffichée : l'interface demande de la saisir deux fois et de confirmer qu'elle est notée ailleurs. **Perdue, les sauvegardes le sont aussi.** Un bouton « Vérifier ma phrase » permet de s'en assurer.
2. **Quatre destinations**, une de chaque sorte, cumulables :

   | Destination | Pour qui | À savoir |
   |---|---|---|
   | Dossier `/backups` | NAS déjà monté sur la machine, second disque | à monter dans le fichier Compose ; refusé s'il n'est pas monté, sinon les copies resteraient dans le conteneur |
   | SFTP | toute machine où `scp` marche : autre serveur, NAS, hébergeur | par clé seulement ; voir ci-dessous |
   | S3 | OVH, Scaleway, Backblaze, MinIO… | HTTP permis sur le réseau local : le secret n'y circule pas |
   | WebDAV | Nextcloud, NAS | HTTPS exigé, car le mot de passe y circule |

   **SFTP plutôt que `scp`** : même serveur SSH, même port, mêmes clés, et c'est ce que la commande `scp` emploie elle-même depuis OpenSSH 9. L'ancien protocole ne sait ni lister ni effacer sans ouvrir un shell sur la machine distante ; SFTP permet au contraire un compte enfermé dans son dossier, sans shell.

   - Gatewarden **crée sa propre clé** (Ed25519) et affiche la ligne à coller dans `authorized_keys`. Aucune clé existante n'est à lui confier, et aucun mot de passe n'est accepté.
   - **L'empreinte du serveur** est montrée au premier essai et doit être acceptée. Si elle change ensuite, rien n'est envoyé et une alerte part.

   L'interface dit clairement qu'un dossier sur le même disque ne protège pas de la panne de ce disque.
3. **Une par jour**, à l'heure choisie (3 h par défaut). Machine éteinte à cette heure : rattrapée dix minutes après le démarrage. « Sauvegarder maintenant » lance la même opération.
4. **On garde 7 jours, 4 semaines et 6 mois** (réglable), soit 17 fichiers au plus. « Tout garder » est possible, pour qui préfère les règles de son hébergeur.
5. **Chaque sauvegarde est relue avant l'envoi** : déchiffrée, base vérifiée. Après l'envoi, sa taille est redemandée à la destination.
6. **Échec :** nouvel essai après 5, 15 puis 60 minutes. Une destination en panne n'empêche pas les autres. Nouvelle alerte `backup` : une destination sans réussite depuis 30 heures. Le tableau de bord le montre aussi.
7. **Nom des fichiers :** `gatewarden-<installation>-2026-12-25-0300.age`, où `<installation>` est un identifiant tiré au hasard, **renouvelé à chaque restauration**. Deux machines issues de la même sauvegarde n'effacent donc jamais leurs copies l'une de l'autre. Contrepartie : après une restauration, les anciennes copies ne sont plus triées ; l'interface le dit.
8. **La page « Sauvegarde » liste les copies**, avec « Télécharger ». Restaurer passe par le formulaire actuel : le fichier, puis sa phrase.
9. **Un intrus maître de Gatewarden peut effacer les copies** que ses clés permettent d'effacer. La documentation montre comment l'empêcher : clé S3 sans droit d'effacement, ou versions gardées par l'hébergeur. Un refus d'effacer est donc un avertissement, pas un échec.
10. Les requêtes et statistiques restent hors des sauvegardes. Version prévue : `v0.8.0`.

## Ce que le code donne déjà (relu le 2026-12-25)

- `backup.Write(ctx, w, store, dataDir, version, passphrase, now)` et `backup.Extract(r, passphrase, dir)` : écriture et relecture complètes, 64 Mio au plus, 256 Mio de mémoire pendant une seconde.
- `router.backup` (mutex) interdit deux opérations à la fois, mais il appartient à l'API : à partager avec le service. Une restauration réussie le garde jusqu'au redémarrage.
- `store.CopyTo` retire sessions et alertes en cours ; `prepareDatabase`, à la restauration, est l'endroit où renouveler l'identifiant.
- Alertes : `Kinds`, `ruleFor`, `Sources` et `text.go` accueillent une sorte de plus ; `locales.test.ts` exige ses textes.
- `internal/api/alerts.go` montre comment garder un secret sans le rendre, et ne le réemployer que vers le même serveur ; `SecretField.svelte` en est le champ.
- Le conteneur tourne en root avec `umask 077` : les fichiers de `/backups` appartiennent à root, en 0600. Sur un partage NFS, root est souvent refusé : l'essai doit le dire.

## Review Focus

- Changement d'heure, horloge fausse au démarrage (Raspberry Pi sans pile) : ni deux sauvegardes, ni journée sautée, ni copies effacées parce que « trop vieilles ».
- Arrêt au milieu d'une écriture ou d'un envoi : aucun fichier partiel qui ait l'air d'une sauvegarde.
- Partage réseau démonté ou figé : un appel qui ne rend jamais la main ne doit bloquer ni l'arrêt, ni les sites, ni les autres destinations.
- Disque plein, quota atteint, clé révoquée, dossier supprimé, horloge décalée refusée par S3 : cause dite en clair.
- Destination partagée avec d'autres fichiers ou une autre installation : aucun n'est lu ni effacé.
- Phrase changée : les anciennes copies s'ouvrent toujours avec l'ancienne ; l'interface le rappelle.

---

### Tâche 1 : quand sauvegarder, quoi garder

**Files:** Create `internal/autobackup/{schedule,keep}.go`, `internal/store/autobackup.go`, `internal/store/migrations/0012_autobackup.sql`, et tests. Modify `internal/backup/restore.go`.

**Interfaces — Produces:**

- `autobackup.Due(now, last time.Time, hour int, loc *time.Location) bool` : `last` est la dernière réussite.
- `autobackup.Keep{Days, Weeks, Months int}` ; `Expired(names []string, id string, k Keep, now time.Time) []string`, fonction pure ; `Name(id string, at time.Time) string`.
- `store.AutoBackup{Enabled bool; Hour int; Zone string; Keep; Folder, SFTP, S3, WebDAV; Secrets json:"-"; Installation string; Version int}`, une ligne ; table `backup_runs(destination, at, name, size, code)`, 100 lignes gardées.

- [ ] **Step 1 :** `TestDue` : heure atteinte, déjà faite aujourd'hui, machine éteinte trois jours, passages à l'heure d'été et d'hiver à 2 h 30, horloge reculée d'un an.
- [ ] **Step 2 :** `TestExpired` : 400 jours simulés, un fichier par jour, donnent 17 fichiers au plus ; trous dans la série ; noms étrangers, autre installation et dates futures jamais rendus ; la plus récente jamais rendue, même avec tout à zéro.
- [ ] **Step 3 :** `TestRestoreNewInstallation` : l'identifiant change à la restauration, les autres réglages restent. `TestMigrateAutoBackup` : base en version 11, tout éteint. Commit `feat: plan automatic backups`.

### Tâche 2 : les destinations

**Files:** Create `internal/autobackup/{destination,folder,sftp,s3,webdav}.go`, et tests.

**Interfaces — Produces:** `Destination interface{ Put(ctx, name string, r io.ReadSeeker, size int64) error; List(ctx) ([]File, error); Get(ctx, name string) (io.ReadCloser, error); Delete(ctx, name string) error }` ; `File{Name string; Size int64}` ; `Error{Code string; Status int}` : `backup_auth`, `backup_missing`, `backup_full`, `backup_readonly`, `backup_unmounted`, `backup_unreachable`, `backup_timeout`, `backup_certificate`, `backup_clock`, `backup_host_key`, `backup_rejected`.

- [ ] **Step 1 :** une même suite `testDestination` jouée contre les quatre : écrire, lister, relire, effacer ; plus de 1 000 objets ; noms étrangers laissés de côté.
- [ ] **Step 2 :** dossier : fichier temporaire, `fsync`, puis renommage ; `/backups` non monté refusé (lecture de `/proc/self/mountinfo`) ; lecture seule ; partage figé, abandonné après le délai.
- [ ] **Step 3 :** SFTP : envoi sous un nom provisoire puis renommage, y compris vers un serveur sans l'extension `posix-rename` ; empreinte inconnue ou changée refusée avant toute authentification ; compte limité à SFTP et enfermé dans son dossier ; quota atteint ; serveur qui se fige.
- [ ] **Step 4 :** S3 : signature vérifiée avec les exemples publiés par AWS ; adresse par chemin et par sous-domaine ; région ; préfixe ; `RequestTimeTooSkewed` devient `backup_clock`.
- [ ] **Step 5 :** WebDAV : HTTPS exigé, `MKCOL` du dossier, envoi sous un nom provisoire puis `MOVE`. Partout : redirections non suivies, réponses bornées, aucune erreur contenant un secret. Commit `feat: backup destinations`.

### Tâche 3 : le service et l'alerte

**Files:** Create `internal/autobackup/service.go`, et tests. Modify `cmd/gatewarden/main.go`, `internal/api/{router,backup}.go`, `internal/alert/{alert,probes,text}.go`.

**Interfaces — Produces:** `autobackup.New(store, dataDir, version, lock *sync.Mutex, minute time.Duration)`, `Run(ctx)`, `Now(ctx) error`, `Status() map[string]Status{Last, Next time.Time; Name, Code string}` ; `alert.Backup = "backup"`, `Sources.Backups func() []BackupState`.

- [ ] **Step 1 :** `TestService` : fichier écrit, relu, envoyé, trié ; une destination en panne n'arrête pas l'autre et n'efface rien chez elle ; reprises à 5, 15, 60 min ; jamais en même temps qu'une sauvegarde manuelle ou une restauration.
- [ ] **Step 2 :** arrêt pendant l'envoi : rien de partiel, fin en moins de 5 s, reprise au démarrage suivant.
- [ ] **Step 3 :** alerte `backup` après 30 h sans réussite, et son retour ; rien tant que les sauvegardes automatiques sont éteintes ; première journée laissée tranquille.
- [ ] **Step 4 :** mesurer sur la machine d'essai la mémoire et l'effet sur le débit des sites. **Objectif : aucun ralentissement visible, moins de 300 Mio pendant deux secondes au plus.** Commit `feat: back up every day`.

### Tâche 4 : l'API et la page « Sauvegarde »

**Files:** Create `internal/api/autobackup.go`, `web/src/components/{AutoBackup,BackupList}.svelte`, et tests. Modify `Backup.svelte`, `Dashboard.svelte`, `api.ts`, locales.

| Route | Rôle |
|---|---|
| `GET`, `PUT /api/backup/auto` | réglages et état ; le mot de passe du compte est redemandé pour changer phrase ou destination |
| `POST /api/backup/auto/test` | écrit, relit et efface un petit fichier avec les réglages saisis |
| `POST /api/backup/auto/key` | crée ou renouvelle la clé SSH ; seule la partie publique est rendue |
| `POST /api/backup/auto/run` | sauvegarde maintenant |
| `POST /api/backup/auto/check` | dit si une phrase est la bonne ; mêmes limites d'essais qu'une connexion |
| `GET /api/backup/files`, `POST …/download` | copies de cette installation ; le téléchargement redemande le mot de passe |

- [ ] **Step 1 :** `TestAutoBackupSettings` : mot de passe exigé — sans quoi une session volée enverrait toutes les clés privées, avec sa propre phrase, vers sa propre destination ; secrets jamais rendus, ni réemployés vers un autre serveur ; modification concurrente refusée ; 401 sans session.
- [ ] **Step 2 :** page : état en tête (« Dernière réussite : cette nuit à 3 h, 2 copies »), réglages, puis liste ; la sauvegarde manuelle et la restauration restent en dessous.
- [ ] **Step 3 :** tableau de bord : « Aucune sauvegarde automatique » avec un lien, et la destination en échec. Commit `feat: automatic backups page`.

### Tâche 5 : documentation et vérification d'ensemble

**Files:** Modify `README.md`, `CHANGELOG.md`, `docs/installation.md`, `docker-compose.yml`, `deploy/docker-compose.yml`, `test/{e2e,browser,upgrade,compose}/*`.

- [ ] **Step 1 :** guide : un exemple complet par destination, le compte SFTP sans shell et enfermé dans son dossier (`internal-sftp`, `ChrootDirectory`), la clé S3 sans droit d'effacer, « Tester sa sauvegarde » (la restaurer sur une machine d'essai), et le passage de `cron` à l'automatique. Ligne `/backups` présente mais commentée dans les fichiers Compose.
- [ ] **Step 2 :** E2E avec de vrais OpenSSH, MinIO et WebDAV : sauvegarde, destination arrêtée → alerte, retour ; **copie téléchargée puis restaurée sur la machine neuve du banc**.
- [ ] **Step 3 :** mise à jour depuis la 0.7.0 : rien d'activé, sauvegarde manuelle inchangée.
- [ ] **Step 4 :** Chromium à 1440 et 1024 px, au clavier aussi ; suites complètes. Commit `docs: describe automatic backups`, puis relecture indépendante.

## À vérifier par l'auteur

- Votre vraie destination : le bouton d'essai, puis une restauration sur une autre machine. Une sauvegarde jamais restaurée n'est qu'un espoir.

## Hors de ce plan

- Google Drive, Dropbox : un partage monté ou WebDAV en attendant.
- SFTP avec un mot de passe, ou avec une clé apportée.
- Restaurer directement depuis la destination, sur une machine neuve comprise.
- Sauvegarder les services situés derrière Gatewarden, ou les requêtes enregistrées.
- Certificat privé d'un NAS en WebDAV : passer par le dossier monté.
