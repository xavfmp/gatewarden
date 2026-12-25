# Gatewarden 0.9.0 : double authentification des administrateurs — plan d'implémentation

> **Exécution :** superpowers:executing-plans, tâche par tâche, tests d'abord ; une relecture indépendante de la branche à la fin. Après la 0.8.0 (sauvegardes automatiques), dont il ajuste une route.

**Goal:** qu'un mot de passe volé ou deviné ne suffise plus à ouvrir l'administration, sans qu'un téléphone perdu n'enferme son propriétaire dehors.

**Architecture:** `internal/auth` calcule et vérifie les codes à six chiffres (TOTP) et les codes de secours. La connexion passe en deux temps : le mot de passe donne un jeton d'attente de cinq minutes, le code l'échange contre une session. Une seule fonction, `confirm`, redemande mot de passe et code pour toutes les actions sensibles.

**Tech Stack:** bibliothèque standard de Go (`crypto/hmac`). Dans l'interface, `qrcode-generator` (MIT, sans dépendance) dessine le QR code localement.

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md` ne la prévoit pas : « Choix de ce plan » en tient lieu. Demandé par l'auteur le 2026-12-25.

## Global Constraints

- Docker pour tout ; x86_64 et ARM64 ; AGPL-3.0.
- Tout documenté, dans le code aussi. Interface en FR et EN ; administration pour ordinateur, 1024 px et plus, utilisable au clavier.
- Commits sans mention d'assistant ; rien n'est poussé ni publié sans l'accord de l'auteur.
- Une migration livrée ne change plus : ce lot ajoute `0013`.
- **Facultative** : après la mise à jour, chacun se connecte comme avant.
- **Toujours un moyen de rentrer** pour qui a la main sur la machine.
- Le secret et les codes de secours sont montrés une fois, à la création ; ils ne ressortent ni de l'API, ni des journaux, ni du journal des changements.
- Une réponse ne dit jamais si c'est l'adresse ou le mot de passe qui est faux, ni qu'un compte a la double authentification avant que le mot de passe ne soit bon.

## Choix de ce plan (à contester)

1. **Un code à six chiffres, pas une passkey.** Les navigateurs refusent les passkeys sur une adresse IP et sur une page sans HTTPS ; or l'interface s'ouvre d'ordinaire sur `http://192.168.1.10:81`. Un code marche partout, avec n'importe quelle application : Aegis, Google Authenticator, Bitwarden, 1Password… Les passkeys viendront quand l'administration aura son propre nom en HTTPS.
2. **Dix codes de secours**, à usage unique, à noter à la création. Sans eux ni téléphone : `gatewarden disable-2fa adresse`, sur la machine, comme `reset-password` aujourd'hui.
3. **On ne l'active qu'en donnant un code valable** : une application mal réglée ne peut pas enfermer son propriétaire. Activer ferme les autres sessions du compte.
4. **Le code est aussi redemandé** partout où le mot de passe l'est : télécharger une sauvegarde, restaurer, changer de mot de passe, effacer toutes les requêtes, régler les sauvegardes automatiques. S'y ajoutent retirer la double authentification et refaire les codes de secours.
5. **Ajouter ou retirer un administrateur redemandera le mot de passe**, et le code s'il y en a un. Aujourd'hui, une session ouverte suffit : elle permettrait de créer un compte sans double authentification et de contourner tout le reste.
6. **Option « L'exiger de tous les administrateurs »** : à la connexion suivante, qui ne l'a pas doit l'activer avant toute autre chose. Seul un administrateur qui l'a déjà peut l'imposer.
7. **Un administrateur peut la retirer à un autre** (téléphone perdu), avec son propre mot de passe et son code ; c'est écrit au journal des changements, et les sessions du compte visé se ferment.
8. **Essais limités par compte**, et pas seulement par adresse : derrière Docker, tout le monde peut avoir la même. Cinq codes faux en 15 minutes bloquent la seconde étape de ce compte, pas les sessions déjà ouvertes. Réussir la première étape ne remet pas ce compteur à zéro.
9. **Un code ne sert qu'une fois**, avec une tolérance de 30 secondes d'avance ou de retard. Conséquence : deux actions sensibles de suite demandent d'attendre le code suivant ; l'interface le dit.
10. Pas de « se fier à cet appareil » : une session dure déjà 12 heures. Version prévue : `v0.9.0`.

## Ce qu'elle ne protège pas

À écrire dans le guide, sans détour :

- **En HTTP sur le réseau local**, qui écoute ce réseau peut voler la session après la connexion. La double authentification n'y change rien ; seul HTTPS le peut.
- **Qui a la main sur la machine ou sur `/data`** peut tout : le secret y est en clair, comme les clés des certificats.
- **Une sauvegarde d'avant l'activation**, restaurée, la retire.

## Ce que le code donne déjà (relu le 2026-12-25)

- `login` vérifie le mot de passe, puis crée la session dans une transaction (`PasswordUnchanged`, `CreateSession`) ; `throttle` compte par adresse IP et s'efface après un succès.
- `checkPassword` sert à `createBackup`, `restore`, `changePassword` et à l'effacement des requêtes (`logs.go`) ; c'est lui que `confirm` remplace. La restauration lit ses champs dans un formulaire (`fields["password"]`), et `readFields` en accepte quatre au plus avant le fichier.
- `createUser` et `deleteUser` ne redemandent rien.
- `auth.NewLimiter(now, max, window)` compte par clé quelconque ; `auth.NewToken`, `auth.HashToken` pour les jetons.
- `cmd/gatewarden` a déjà `reset-password` ; il ne touchera pas à la double authentification.
- `requireUser` est le passage obligé de toutes les routes : l'obligation du choix 6 s'y applique.
- Les membres du portail ont les passkeys (`internal/portal`) : rien n'y change.

## Review Focus

- Horloge du serveur fausse (Raspberry Pi sans pile) : tous les codes sont refusés. L'écran doit montrer l'heure du serveur, et la commande de secours marcher.
- Deux connexions simultanées avec le même code ; le même code de secours envoyé deux fois en même temps : une seule réussit.
- Mot de passe changé, compte supprimé ou double authentification retirée entre les deux étapes.
- Obligation activée alors qu'un administrateur est connecté sans elle ; dernier administrateur ; fermeture de l'onglet au milieu de l'activation.
- Onglet resté ouvert sur l'étape du code plus de cinq minutes, ou redémarrage de Gatewarden à ce moment.
- Gestionnaires de mots de passe : code rempli tout seul, collé avec une espace au milieu.

---

### Tâche 1 : codes et stockage

**Files:** Create `internal/auth/{totp,recovery}.go`, `internal/store/secondfactor.go`, `internal/store/migrations/0013_second_factor.sql`, `cmd/gatewarden/secondfactor.go`, et tests. Modify `cmd/gatewarden/main.go`.

**Interfaces — Produces:**

- `auth.NewSecret() string` (base32, 160 bits) ; `auth.CheckCode(secret, code string, now time.Time, last int64) (step int64, ok bool)` ; `auth.KeyURI(secret, email string) string`.
- `auth.NewRecoveryCodes() (shown, hashes []string)` : dix codes de 50 bits, forme `xxxxx-xxxxx`.
- `store.SecondFactor(ctx, userID)`, `EnableSecondFactor(tx, …)`, `UseStep(tx, userID, step) error`, `UseRecoveryCode(tx, userID, hash) (left int, err error)`, `DisableSecondFactor(tx, userID)`, `RequireSecondFactor(tx, bool)`.

- [ ] **Step 1 :** `TestCheckCode` : valeurs publiées de la RFC 6238 ; une période d'avance et de retard, pas deux ; code déjà employé refusé ; espaces tolérées.
- [ ] **Step 2 :** `TestRecoveryCodes` : usage unique, y compris à deux en même temps ; majuscules et tiret indifférents ; seules les empreintes sont en base.
- [ ] **Step 3 :** `TestDisable2FACommand`, serveur en marche ; `TestMigrateSecondFactor` : base en version 12, personne ne l'a, rien n'est exigé. Commit `feat: second factor codes`.

### Tâche 2 : la connexion en deux temps

**Files:** Modify `internal/api/{auth,password,backup,autobackup,logs,users,router}.go`. Create `internal/api/secondfactor.go`, et tests.

**Interfaces — Produces:** `rt.confirm(w, r, s, password, code string) (id int64, hash string, ok bool)`, qui remplace `checkPassword`.

| Route | Rôle |
|---|---|
| `POST /api/login` | comme avant sans double authentification ; sinon `{"next":"code","ticket":…}`, sans cookie |
| `POST /api/login/code` | `ticket` et code, ou code de secours → session |
| `POST /api/me/second-factor` | mot de passe → secret et adresse du QR code ; rien n'est encore actif |
| `POST /api/me/second-factor/enable` | code valable → actif, et codes de secours |
| `POST /api/me/second-factor/codes`, `…/disable` | nouveaux codes ; retrait |
| `POST /api/users/{id}/second-factor/disable` | retrait à un autre administrateur |
| `PUT /api/second-factor/required` | l'exiger de tous |

- [ ] **Step 1 :** `TestLoginCode` : les deux étapes ; ticket à usage unique, cinq minutes, lié à l'empreinte du mot de passe ; aucune session ni cookie avant le code ; réponse identique pour un compte inconnu.
- [ ] **Step 2 :** `TestCodeThrottle` : cinq codes faux bloquent ce compte, même depuis d'autres adresses et même en repassant par le mot de passe ; les autres comptes ne sont pas gênés.
- [ ] **Step 3 :** `TestConfirm` : chaque route du choix 4 et du choix 5 refuse sans code. Un test parcourt la liste des routes pour qu'une nouvelle ne soit pas oubliée.
- [ ] **Step 4 :** `TestRequired` : une session sans double authentification n'atteint que `me`, l'activation et la déconnexion. Journal des changements : `user.2fa.enable`, `.disable`, `.recovery`, `.required`, sans secret. Commit `feat: two-step admin login`.

### Tâche 3 : l'interface

**Files:** Create `web/src/components/{SecondFactor,ConfirmFields}.svelte`, et tests. Modify `Login.svelte`, `Account.svelte`, `Users.svelte`, `Backup.svelte`, `RestoreForm.svelte`, `LogSettings.svelte`, `Dashboard.svelte`, `App.svelte`, `api.ts`, `package.json`, locales.

- [ ] **Step 1 :** connexion : seconde étape avec `autocomplete="one-time-code"`, le champ prend le clavier, « Utiliser un code de secours », retour au mot de passe si le ticket a expiré.
- [ ] **Step 2 :** « Mon compte » : QR code et clé à recopier, saisie du premier code, puis codes de secours à copier ou télécharger, avec confirmation qu'ils sont notés. Code refusé : l'heure du serveur s'affiche à côté de celle du navigateur.
- [ ] **Step 3 :** `ConfirmFields` (mot de passe et code) dans toutes les actions sensibles, ajout et retrait d'administrateur compris.
- [ ] **Step 4 :** « Utilisateurs » : qui l'a, retrait, et l'exigence pour tous. Tableau de bord : rappel si l'administration est ouverte au réseau et que le compte ne l'a pas ; trois codes de secours restants ou moins. Commit `feat: second factor pages`.

### Tâche 4 : documentation et vérification d'ensemble

**Files:** Modify `README.md`, `CHANGELOG.md`, `SECURITY.md`, `docs/installation.md`, `docker-compose.yml`, `deploy/docker-compose.yml`, `test/{e2e,browser,upgrade}/*`.

- [ ] **Step 1 :** guide : l'activer, téléphone perdu ou changé, l'exiger, et « Ce qu'elle ne protège pas ».
- [ ] **Step 2 :** E2E : activation, connexion, code de secours, `disable-2fa` ; sauvegarde puis restauration avec double authentification, qui doit toujours marcher ensuite.
- [ ] **Step 3 :** Chromium : activation complète au clavier, le QR code affiché étant relu et comparé à la clé ; politique de contenu respectée.
- [ ] **Step 4 :** mise à jour depuis la 0.8.0 : connexion inchangée, session ouverte conservée. Suites complètes. Commit `docs: describe second factor`, puis relecture indépendante.

## À vérifier par l'auteur

- Votre application habituelle sur votre téléphone : scanner, se connecter, puis se connecter une fois avec un code de secours.

## Hors de ce plan

- **L'administration en HTTPS**, avec son propre nom : c'est la vraie suite, et ce qui permettra les passkeys.
- Code à six chiffres pour les membres du portail : ils ont les passkeys.
- Droits différents selon l'administrateur ; liste de ses sessions ouvertes.
