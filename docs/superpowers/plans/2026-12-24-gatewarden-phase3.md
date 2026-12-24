# Gatewarden phase 3 : portail d'authentification — plan d'implémentation

> **Exécution :** superpowers:executing-plans, tâche par tâche, tests d'abord ; une relecture indépendante de la branche à la fin.

**Goal:** mettre une connexion devant n'importe quel site, avec quelques utilisateurs gérés dans Gatewarden, des passkeys, et un LDAP seulement si on en a un.

**Architecture:** un portail intégré à Gatewarden, servi par une socket Unix que seul Caddy utilise. Pour un site protégé, Caddy demande au portail avant chaque requête (`verify`) ; sans session, le visiteur va se connecter sur l'adresse du portail, puis revient avec un code à usage unique, échangé contre un cookie propre au site. Comptes, passkeys et sessions sont dans la base SQLite.

**Tech Stack:** s'ajoutent `go-webauthn/webauthn` v0.18.2 (BSD-3) et `go-ldap/ldap/v3` v3.4.15 (MIT) ; pour les tests, `descope/virtualwebauthn` v1.0.5 (MIT) et l'image `lldap/lldap` 0.6.4, non redistribuée. Aucun module Caddy de plus.

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md` (« Architecture », « Comportement en cas de panne », phase 3), modifié avec ce plan : portail unique au lieu des « domaines de session ».

## Global Constraints

- Docker pour tout ; x86_64 et ARM64 ; AGPL-3.0, licences des bibliothèques livrées avec l'image.
- Tout documenté, dans le code aussi. Interface FR et EN, aucun texte en dur ; utilisable au clavier et à 375 px.
- Commits sans mention d'assistant ; rien n'est poussé ni publié sans l'accord de l'auteur.
- La base fait foi ; une migration livrée ne change plus : ce lot ajoute `0007`.
- **Dans le doute, l'accès est refusé** : portail arrêté, base illisible, LDAP injoignable au moment de se connecter. Une session ouverte continue jusqu'à son expiration.
- **Aucun LDAP ni autre service n'est nécessaire** : l'installation de base reste un seul conteneur, et aucun écran n'oblige à passer par LDAP.
- L'interface d'administration reste indépendante du portail : un portail mal réglé ne peut pas enfermer l'administrateur dehors.
- Aucun secret dans l'API, les journaux ou l'audit : mot de passe LDAP, liens d'invitation, codes, jetons. Jetons et codes sont en base sous forme d'empreinte.
- Un site non protégé garde exactement la configuration d'aujourd'hui.

## Choix de ce plan (à contester)

1. **Deux sortes de comptes.** Les administrateurs (page « Utilisateurs », port 81) ne changent pas. Les **membres** se connectent aux sites et n'accèdent jamais à l'administration.
2. **Un seul portail pour tous les domaines.** Le design prévoyait un cookie par domaine parent, donc un portail par domaine. Avec un cookie par site :
   - un site compromis ne reçoit jamais de quoi entrer sur les autres ;
   - `a.exemple.fr` et `b.autre.org` partagent la même connexion ;
   - une passkey est enregistrée une seule fois.

   Prix : une redirection de plus, invisible, à la première visite de chaque site.
3. **Le portail est un hôte comme un autre** (variante `portal`, une seule), par exemple `auth.exemple.fr` : mêmes choix de certificat, CrowdSec possible, HTTPS obligatoire.
4. **Connexion par passkey ou par mot de passe**, au choix du membre. La passkey exige toujours l'empreinte, le visage ou le code de l'appareil. Un site peut **exiger une passkey**. Pas de code à six chiffres (TOTP) : la passkey remplit ce rôle, en mieux.
5. **Invitation par lien**, sans serveur de courriel : l'administrateur crée le membre et lui transmet un lien valable 72 h, utilisable une fois. Le membre y crée sa passkey, son mot de passe, ou les deux. Le même lien sert en cas de passkey perdue. L'administrateur ne connaît jamais le mot de passe.
6. **Règle par site** : public, tous les membres, ou seulement certains groupes et membres. Une liste devenue vide n'admet personne. Un groupe est un simple nom ; un groupe LDAP du même nom compte comme le groupe local.
7. **Chemins sans connexion**, par site, pour les applications mobiles et les webhooks (`/api/…`). Réglage avancé, avec avertissement.
8. **LDAP en lecture seule**, un seul annuaire. Un membre LDAP apparaît dans la liste à sa première connexion et peut ensuite ajouter une passkey. À nom égal, le membre local l'emporte.
9. **Durées réglables** : session fermée après 24 h sans visite, et au plus après 7 jours ; 30 jours avec « Rester connecté ».
10. **Ordre des contrôles** : CrowdSec, connexion, puis WAF. Une requête anonyme ne coûte pas d'analyse et n'atteint jamais la cible.
11. Version prévue : `v0.3.0`.

## Faits vérifiés (essais du 2026-12-24)

**Caddy 2.11.9, `reverse_proxy` vers une socket Unix avec `handle_response` :**

- Accès accordé : la requête arrive entière à la cible (POST de 5 Mio), WebSocket compris. Refus : la réponse du portail (302, `Set-Cookie`, `Location`) va telle quelle au visiteur ; un WebSocket refusé reçoit le 302.
- Coût, 32 connexions simultanées sur la machine d'essai : 47 400 → 30 700 requêtes/s, p50 0,50 → 0,81 ms, avec un portail factice. La lecture de la session s'y ajoutera : à mesurer en tâche 3.
- Un visiteur qui envoie `Remote-User`, `Remote_User`, `remote-groups`, `X-Forwarded-Uri` ou `X-Forwarded-For` ne trompe ni le portail ni la cible, si ces en-têtes sont retirés avant puis posés par Caddy.
- Caddy **ajoute les paramètres de la requête à l'adresse réécrite** (`/verify/7?x=1`) : le portail ne doit lire que `X-Forwarded-Uri`. Celui-ci garde l'écriture d'origine (`/a%2fb/../c`).
- Le filtre `path` ignore la casse et les `//` : `/.GATEWARDEN/` et `//.gatewarden/` vont aussi au portail, qui doit répondre 404 à tout chemin inexact.
- Fermer la socket ne coupe pas les connexions déjà ouvertes par Caddy : l'arrêt du portail doit les fermer aussi.

**Passkeys, `go-webauthn` avec un authentificateur simulé :** création, puis connexion **sans saisir de nom**. Refusées : une réponse venue d'une autre adresse, et une réponse sans vérification de la personne. `SessionData.Expires` est vide par défaut : c'est à nous de limiter la durée d'un défi. Les navigateurs exigent un certificat reconnu : une passkey ne marche pas derrière un certificat interne que l'appareil n'a pas adopté.

**LDAP, `go-ldap` avec un vrai LLDAP 0.6.4 :** recherche par nom ou par courriel, sans égard à la casse ; `memberOf` et `entryUUID` disponibles ; groupes trouvés aussi par `(member=<dn>)`. `*` et `ali)(uid=*`, échappés, ne trouvent personne. La bibliothèque refuse un mot de passe vide, que certains annuaires acceptent. Non essayés : OpenLDAP et Active Directory.

## Review Focus

- Un visiteur sans session, ou d'un groupe non admis, cherche à atteindre la cible : HTTP en clair, autre écriture du chemin, WebSocket, HTTP/3, chemin exempté détourné (`/api/../admin`, `/api/%2e%2e/admin`, `//api`), en-têtes imités.
- Lien piégé : redirection vers un site étranger, code volé ou rejoué, code d'un site présenté à un autre, victime connectée à son insu sur le compte de l'attaquant.
- Portail public sur Internet : essais de mots de passe en masse, noms de comptes devinés par la réponse ou le temps, calculs de mots de passe saturés, membres légitimes bloqués parce qu'ils partagent l'adresse de l'attaquant.
- Membre supprimé, désactivé, retiré d'un groupe ou de LDAP, ou dont une passkey est retirée : l'accès cesse, sur tous les sites déjà ouverts.
- LDAP en panne, lent, ou renvoyant deux personnes : personne n'entre par erreur, les membres locaux ne sont pas gênés, et l'interface dit pourquoi.
- Restauration, mise à jour depuis la 0.2, changement d'adresse du portail : pas de site ouvert par accident ; ce qui est perdu (passkeys) est annoncé avant.

---

### Tâche 1 : membres, groupes et règles d'accès

**Files:** Create `internal/store/migrations/0007_portal.sql`, `internal/store/members.go`, `internal/host/access.go`, et tests. Modify `internal/host/{host,validate,diff}.go`, `internal/store/{hosts,snapshot}.go`, `internal/backup/restore.go`.

**Interfaces — Produces:**

- Tables `members`, `member_passkeys`, `member_invites`, `member_sessions`, `member_sites`, `portal_settings`.
- `store.Member{ID int64; Name, DisplayName, Email string; Groups []string; Source string /* local|ldap */; ExternalID string; Enabled, HasPassword bool; Passkeys int; LastLogin int64; Version int}`. `Name` : minuscules, `^[a-z0-9][a-z0-9._-]{0,63}$`, unique. Groupe : 1 à 64 caractères, sans virgule ni caractère de contrôle.
- `host.KindPortal` et `host.Access`, à plat dans `Host` comme `Security` :

| Champ (JSON) | Valeurs |
|---|---|
| `Access` (`access`) | `public` (défaut), `members` (tous), `selected` |
| `AccessGroups`, `AccessMembers` | qui est admis, avec `selected` seulement ; 100 au plus |
| `AccessPasskey` (`accessPasskey`) | session ouverte par passkey exigée |
| `AccessPaths` (`accessPaths`) | 20 préfixes au plus, commençant et finissant par `/` |

- [ ] **Step 1 :** `TestValidateAccess` : `members` et `selected` exigent un certificat (`needs_tls`) et `forceHttps` ; il faut un portail (`needs_portal`) ; membre inconnu refusé ; `selected` demande au moins un choix à la saisie ; un groupe encore sans membre est accepté, car ceux de LDAP ne sont connus qu'à la première connexion ; `/`, `..`, `%`, `;`, `\` et `//` refusés dans un chemin exempté.
- [ ] **Step 2 :** `TestValidatePortal` : un seul portail, un seul nom, sans joker, TLS obligatoire ; impossible de le supprimer, le désactiver ou changer sa variante tant qu'un site actif en dépend (`portal_in_use`).
- [ ] **Step 3 :** `TestMigratePortal` : base en version 6 → tous les sites `public`, rien d'autre ne change. `TestRestoreClosesSessions` : une restauration vide sessions et invitations.
- [ ] **Step 4 :** `TestMemberDeletion` : supprimer ou désactiver un membre efface ses sessions dans la même transaction ; un identifiant n'est jamais réutilisé ; si c'était le seul admis d'un site, **plus personne n'y entre**, jamais l'inverse. Commit `feat: members and per-site access rules`.

### Tâche 2 : sessions, connexion et contrôle d'accès

**Files:** Create `internal/portal/{portal,session,verify,login,handoff}.go` et tests. Modify `internal/auth/{limit,password}.go`, `cmd/gatewarden/main.go`.

**Interfaces — Produces:** `portal.New(store, Config{Now, Passkeys, Directory}) *Portal`, un `http.Handler`, et `Close()` qui coupe aussi les connexions ouvertes. Socket `<run>/portal.sock`, droits `0600`.

| Route | Rôle |
|---|---|
| `GET /verify/{hôte}` | 200 avec `Remote-User`, `Remote-Name`, `Remote-Email`, `Remote-Groups` ; sinon 302 (page), 401 (autre requête) ou 403 (non admis) |
| `POST /api/login`, `POST /api/logout`, `GET /api/me` | session du portail |
| `GET /go` | session valide : crée un code et renvoie vers le site |
| `GET /.gatewarden/auth` | sur le site : échange le code contre le cookie |
| `GET`, `POST /.gatewarden/logout` | page de confirmation, puis fermeture partout |

Cookies `__Host-gw_portal`, `__Host-gw_site`, `__Host-gw_state` : `Secure`, `HttpOnly`, `SameSite=Lax`, sans `Domain`.

- [ ] **Step 1 :** `TestVerify`, en table : sans cookie, cookie d'un autre site, session expirée par inactivité ou par durée, membre désactivé, groupe non admis, passkey exigée, base en erreur (refus). « Page » = `GET` ou `HEAD` avec `Sec-Fetch-Mode: navigate`, ou à défaut `Accept: text/html`.
- [ ] **Step 2 :** `TestExemptPaths` : préfixe exact, casse comprise, lu dans `X-Forwarded-Uri`. Tout chemin contenant `..`, `//`, `%2e`, `%2f`, `%5c`, `;` ou `\` n'est jamais exempté. Un chemin exempté ne transmet pas d'identité.
- [ ] **Step 3 :** `TestHandoff` : code de 60 s, à usage unique (deux échanges simultanés : un seul réussit), lié au site, à la session et au `__Host-gw_state` du navigateur. Le retour ne va que vers un nom d'un hôte protégé, avec un chemin commençant par un seul `/`.
- [ ] **Step 4 :** `TestLoginLimits` : 5 essais par adresse et par quart d'heure ; 20 par heure et par compte, **pour le mot de passe seulement** : la passkey reste possible quand un attaquant épuise les essais. Même réponse et même calcul pour un nom inconnu. File d'attente des calculs de mots de passe bornée (503 au-delà), séparée de celle de l'administration.
- [ ] **Step 5 :** ouverture de session : nouveau jeton à chaque connexion ; `POST` refusé si `Origin` n'est pas le portail. Commit `feat: sign-in portal`.

### Tâche 3 : le portail dans Caddy

**Files:** Create `internal/caddycfg/access.go` et test. Modify `internal/caddycfg/build.go`, `phase0/RESULTS.md`.

**Interfaces — Produces:** `accessHandlers(h host.Host, o Options) []any`, entre `crowdsec` et `waf` ; `Options.PortalSocket string`.

- [ ] **Step 1 :** `TestAccessAbsentWhenPublic` : configuration identique à l'octet près à celle de la 0.2. `TestAccessOrder` : crowdsec, accès, waf, cible. `TestAccessHeaders` : les quatre en-têtes d'identité, avec tiret ou souligné, sont retirés à toute requête d'un site protégé, exemptée ou non ; les cookies du portail n'atteignent jamais une cible.
- [ ] **Step 2 :** `TestPortalDown`, vrai Caddy : portail arrêté, connexions gardées comprises → 502, cible jamais appelée, une ligne dans le journal.
- [ ] **Step 3 :** `TestAccess`, vrai Caddy et vrai portail : HTTP/1.1, HTTP/2 et WebSocket, POST de 20 Mio, HTTP redirigé vers HTTPS sans atteindre la cible, chemins détournés de la « Review Focus ».
- [ ] **Step 4 :** mesurer le débit avec de vraies sessions et l'écrire dans `phase0/RESULTS.md`. **Objectif : 20 000 requêtes/s** sur la machine d'essai ; sinon, garder les sessions en mémoire et les effacer à chaque changement. Commit `feat: protect sites with the portal`.

### Tâche 4 : administration des membres et des accès

**Files:** Create `internal/api/{members,portalsettings}.go`, `web/src/pages/Members.svelte`, `web/src/components/AccessTab.svelte`, et tests. Modify `HostForm.svelte`, `Hosts.svelte`, `Layout.svelte`, `api.ts`, locales.

**Interfaces — Produces:** `/api/members` (liste, ajout, modification, suppression), `POST /api/members/{id}/invite` → `{url, expiresAt}`, montré une seule fois ; `DELETE /api/members/{id}/passkeys/{pk}` ; `POST /api/members/{id}/logout` ; `/api/portal/settings` (durées). Audit `member.*` et `portal.*`, sans lien ni secret.

- [ ] **Step 1 :** API : 401, champs refusés, nom déjà pris, version périmée (409) ; un nouveau lien annule le précédent ; aucun lien dans l'audit ni les journaux.
- [ ] **Step 2 :** page « Membres » : liste avec groupes, moyens de connexion et dernière visite ; ajout → lien à copier, avec sa durée ; suppression confirmée. Sans portail, la page explique la première étape : créer `auth.votre-domaine`.
- [ ] **Step 3 :** onglet « Accès » d'un site : public ou réservé, choix des groupes et des membres, passkey exigée, chemins exemptés dans « Avancé ». Avertit si un membre admis n'a pas de passkey alors que le site l'exige, et rappelle que la cible ne doit pas être joignable autrement. La liste des hôtes montre les sites réservés.
- [ ] **Step 4 :** changer l'adresse du portail demande confirmation et donne le nombre de passkeys perdues. Commit `feat: manage members and site access`.

### Tâche 5 : pages du portail et invitations

**Files:** Create `web/portal.html`, `web/src/portal/{main.ts,Portal.svelte,Login.svelte,Invite.svelte,Account.svelte}` et tests, `internal/portal/{pages,invite,account}.go` et tests. Modify `web/vite.config.ts` (seconde entrée), `web/embed.go`, `test/e2e/{docker-compose.yml,run.sh,e2e_test.go}`.

- [ ] **Step 1 :** `TestPortalServesOnlyItsFiles` : aucun fichier ni route de l'administration n'est servi par le portail. En-têtes de sécurité et `Cache-Control: no-store`.
- [ ] **Step 2 :** connexion : passkey proposée d'abord, mot de passe ensuite, « Rester connecté », langue du navigateur. Page 403 : dit avec quel compte on est connecté et propose d'en changer. Aucune boucle de redirection si les cookies sont refusés : un message le dit.
- [ ] **Step 3 :** invitation : lien à usage unique, dont la simple ouverture ne consomme rien (les messageries visitent les liens) ; le jeton est dans le fragment `#`, absent des journaux.
- [ ] **Step 4 :** « Mon compte » : mot de passe (membres locaux), sessions ouvertes, « Tout fermer ». Changer de mot de passe ferme les autres sessions. Toute modification exige une connexion de moins de 10 minutes.
- [ ] **Step 5 :** E2E `TestPortal` : invitation, mot de passe, connexion, puis deux sites de domaines différents ouverts sans se reconnecter, HTTP/3 compris ; déconnexion effective sur les deux ; membre désactivé pendant sa visite. Commit `feat: portal pages and invitations`.

### Tâche 6 : passkeys

**Files:** Create `internal/portal/passkey.go` et test, `web/src/portal/passkey.ts` et test. Modify `Login.svelte`, `Invite.svelte`, `Account.svelte`, `scripts/licences.sh` si besoin.

**Interfaces — Produces:** `POST /api/passkeys/register/{begin,finish}`, `POST /api/passkeys/login/{begin,finish}`, `PATCH` et `DELETE /api/passkeys/{id}`. `RPID` et origine = l'adresse du portail ; `residentKey` et `userVerification` : `required`.

- [ ] **Step 1 :** `TestPasskey` avec `virtualwebauthn` : création puis connexion sans nom ; refus pour une autre origine, sans vérification de la personne, un défi expiré (5 min), rejoué ou d'un autre navigateur, une passkey retirée, un membre désactivé.
- [ ] **Step 2 :** 10 passkeys au plus par membre, nommées par lui. Impossible de retirer son dernier moyen de connexion. Un compteur qui recule est inscrit dans le journal sans bloquer : les passkeys synchronisées n'en ont pas.
- [ ] **Step 3 :** navigateur : proposition automatique dans le champ du nom quand elle existe ; appareil sans passkey, annulation et certificat non reconnu ont chacun un message clair ; le mot de passe reste toujours accessible.
- [ ] **Step 4 :** essai dans un vrai Chromium avec son authentificateur virtuel : invitation, création, connexion, site ouvert. Commit `feat: passkey sign-in`.

### Tâche 7 : LDAP, facultatif

**Files:** Create `internal/directory/ldap.go` et test, `internal/api/directory.go` et test, `web/src/pages/Directory.svelte` et test. Modify `internal/portal/login.go`, `test/e2e/*`.

**Interfaces — Produces:** `directory.Client` : `Login(ctx, name, password) (Person, error)`, `Lookup(ctx, externalID) (Person, error)`, `Test(ctx) (Report, error)` ; erreurs `ErrDenied`, `ErrUnavailable`, `ErrAmbiguous`. Réglages : adresse `ldap://` ou `ldaps://`, StartTLS, certificat d'autorité, compte de lecture, base, filtre et attributs ; modèles LLDAP, OpenLDAP et Active Directory.

- [ ] **Step 1 :** `TestLogin` contre un serveur factice : mot de passe vide refusé avant tout appel, saisie échappée, deux résultats → refus, délai de 5 s, référence suivie jamais. `ldap://` sans StartTLS : accepté avec avertissement (mot de passe en clair sur le réseau).
- [ ] **Step 2 :** un membre LDAP est reconnu par son identifiant stable (`entryUUID`, `objectGUID`) : un nouveau venu portant le nom d'un ancien n'hérite ni de ses passkeys ni de ses accès. Un membre local du même nom n'est jamais cherché dans LDAP.
- [ ] **Step 3 :** groupes relus au plus toutes les 5 minutes pendant une session. Personne disparue ou désactivée : session fermée. LDAP injoignable : la session continue avec les derniers groupes connus, toute nouvelle connexion LDAP est refusée, passkey comprise, et l'administration affiche un avertissement.
- [ ] **Step 4 :** page « Annuaire LDAP », à part et marquée facultative, avec un essai qui montre la personne et les groupes trouvés. Le mot de passe du compte de lecture passe par `Secrets.Add` et ne ressort jamais.
- [ ] **Step 5 :** E2E `TestLDAP` avec LLDAP : connexion, groupe admis puis retiré, annuaire arrêté pendant qu'un membre local se connecte. Commit `feat: optional LDAP directory`.

### Tâche 8 : documentation et vérification d'ensemble

**Files:** Modify `README.md`, `CHANGELOG.md`, `docs/installation.md`, `docs/developpement.md`, `docker-compose.yml`.

- [ ] **Step 1 :** guide « Réserver un site » : créer le portail, inviter quelqu'un, réserver un site ; applications mobiles et chemins exemptés ; transmettre l'identité à une application ; passkey perdue ; LDAP. Limites : la cible reste joignable par qui l'atteint directement, pas d'OIDC, site affiché dans un cadre d'un autre domaine.
- [ ] **Step 2 :** section `0.3.0 (à venir)` du `CHANGELOG.md` ; `GATEWARDEN_VERSION` à `0.3`, à ne fusionner dans `main` qu'au moment de publier.
- [ ] **Step 3 :** mise à jour réelle depuis `ghcr.io/xavfmp/gatewarden:0.2.0` et restauration d'une sauvegarde 0.2.0 : sites, WAF et comptes intacts, tout reste public.
- [ ] **Step 4 :** navigateur, à 1280 et 375 px, au clavier aussi : du portail absent au site réservé. Suites complètes, contenu de l'image, construction pour les deux plateformes. Commit `docs: describe the sign-in portal`, puis relecture indépendante de la branche.

## À vérifier par l'auteur

Une vraie passkey, sur un téléphone et avec un gestionnaire de mots de passe : cela demande le vrai domaine et un certificat public. Active Directory et OpenLDAP, si vous en utilisez un.

## Hors de ce plan

- **OIDC** (« Se connecter avec Gatewarden » dans une application) : lot suivant naturel, sur ces mêmes comptes.
- Passkeys pour l'interface d'administration : elle s'ouvre souvent par une adresse IP en HTTP, où les navigateurs les refusent.
- TOTP, courriels, inscription libre, connexion par Google ou GitHub.
- Accès sans connexion depuis le réseau local : selon le réseau Docker, Gatewarden voit parfois la passerelle au lieu du visiteur, et ouvrirait alors le site à tous.
- Jetons pour les applications qui ne savent pas se connecter ; protection des streams TCP/UDP.
