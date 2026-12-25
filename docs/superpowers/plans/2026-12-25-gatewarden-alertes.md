# Gatewarden 0.7.0 : alertes — plan d'implémentation

> **Exécution :** superpowers:executing-plans, tâche par tâche, tests d'abord ; une relecture indépendante de la branche à la fin.

**Goal:** prévenir l'administrateur par e-mail, ntfy ou webhook quand quelque chose casse, puis quand c'est réparé, sans l'inonder.

**Architecture:** un seul service, `internal/alert`, regarde l'état de Gatewarden chaque minute. Chaque **sonde** dit quels problèmes existent à cet instant ; le **suivi** décide lesquels méritent un message (délais, regroupement, retour à la normale) ; les **canaux** l'envoient. Les trois parties ne se connaissent que par des types simples, et le suivi se teste avec une fausse horloge.

**Tech Stack:** bibliothèque standard de Go (`net/smtp`, `net/http`), aucune dépendance de plus. Mailpit et ntfy dans les essais seulement.

**Spec:** `docs/superpowers/specs/2026-12-23-gatewarden-design.md` ne prévoit pas d'alertes : « Choix de ce plan » en tient lieu. Demandé par l'auteur le 2026-12-25.

## Global Constraints

- Docker pour tout ; x86_64 et ARM64 ; AGPL-3.0.
- Tout documenté, dans le code aussi. Interface et messages en FR et EN, aucun texte en dur ; administration pour ordinateur, 1024 px et plus, utilisable au clavier.
- Commits sans mention d'assistant ; rien n'est poussé ni publié sans l'accord de l'auteur.
- Une migration livrée ne change plus : ce lot ajoute `0011`.
- **Sans canal ni signe de vie réglé, rien ne sort** de Gatewarden : ni message, ni connexion vers l'extérieur.
- **Un canal en panne ne gêne rien** : ni les sites, ni l'interface, ni les autres canaux. Chaque envoi a un délai de 15 s.
- **Aucune donnée de visiteur dans un message** : ni adresse IP, ni chemin, ni paramètre. Seulement le site, le problème, un nombre et une heure.
- Mots de passe, jetons et adresses de webhook ne sortent ni de l'API, ni des journaux, ni du journal des changements.

## Choix de ce plan (à contester)

1. **Ce qui déclenche une alerte**, chaque ligne pouvant être coupée :

   | Problème | Alerte quand | Réglé quand |
   |---|---|---|
   | Connecteur muet, si des sites ou des streams l'emploient | 5 min de silence | 2 min de présence |
   | Site dont la cible ne répond plus | 3 échecs, un par minute | 2 réussites |
   | Certificat | expiré ou bientôt expiré ; obtention en échec depuis 1 h | valide |
   | Erreurs d'un site (5xx) | 20 au moins et 10 % des requêtes, sur 10 min | 10 min sous le seuil |
   | Vague de blocages du pare-feu | 100 sur un site en 10 min (réglable) | 30 min sous le seuil |
   | Gatewarden | configuration refusée, CrowdSec injoignable 10 min, disque presque plein | l'inverse |

2. **Un site se vérifie en ouvrant une connexion à sa cible**, chaque minute, sans envoyer de requête : rien dans les journaux du service, et un site sans visiteurs est surveillé aussi. Une cible qui accepte la connexion mais répond des erreurs relève de la ligne « Erreurs », qui demande des visiteurs.
3. **Une machine éteinte exprès ne doit pas alerter** : une case par site, dans la page « Alertes », l'exclut de la surveillance. Tous les sites actifs sont surveillés au départ.
4. **Un problème, un message** : connecteur muet, pas d'alerte pour chacun de ses sites ; cible en panne, pas d'alerte « Erreurs » pour ce site.
5. **Regroupement** : ce qui arrive dans la même minute part ensemble. Six messages par heure au plus ; au-delà, un seul résumé à la fin de l'heure. Un problème qui revient trois fois en une heure est dit « instable » et ne prévient plus avant une heure de calme. Rappel une fois par jour tant qu'il dure.
6. **Trois canaux, un de chaque** : e-mail (SMTP), ntfy (public ou chez soi), webhook (JSON). Chacun a son bouton « Envoyer un essai », qui dit ce qui ne va pas. Sur le serveur ntfy public, qui connaît le nom du sujet lit les messages, donc le nom de vos sites : l'interface propose un nom impossible à deviner.
7. **SMTP chiffré par défaut** (TLS ou STARTTLS). Sans chiffrement, seulement sans mot de passe, pour un relais local.
8. **« Signe de vie »**, facultatif : Gatewarden appelle une adresse de votre choix toutes les 5 minutes (Uptime Kuma, healthchecks.io…). C'est le seul moyen d'être prévenu si **la machine elle-même** ou la ligne Internet tombe : arrêté, Gatewarden ne peut rien envoyer.
9. **Les alertes ouvertes et l'historique survivent au redémarrage** : pas de second message pour un problème déjà annoncé. 90 jours gardés, 1 000 lignes au plus.
10. Le tableau de bord garde sa liste « À faire », immédiate ; il y gagne les cibles qui ne répondent plus. Version prévue : `v0.7.0`.

## Ce que le code donne déjà (relu le 2026-12-25)

- Connecteurs : `tunnel.Gateway.Status()` (connecté, dernière présence) ; `Dial` joint une cible à travers un connecteur et distingue cible muette et connecteur absent.
- Certificats : `certState` calcule `expiring`, `expired`, `failed`, mais dans le handler de `GET /api/certificates` : à extraire. Les échecs sont en mémoire et s'oublient au redémarrage ; les dates, lues sur le disque, non.
- Erreurs : `logs.Service` ne compte que par heure ; il faut un compteur en mémoire, par minute. Un site réglé sur « rien garder » n'est pas compté : l'interface doit le dire.
- Pare-feu : `waf.Collector.OnEvent` signale chaque événement, mais il est déjà pris par le journal des requêtes : à partager.
- Autres : `Service.LastError()`, `crowdsec.Client.State()`, `freeDisk`.
- Secrets : `Service.Secrets` masque les journaux ; l'annuaire LDAP montre comment garder un mot de passe sans le rendre, et ne le réemployer que vers le même serveur.
- Non essayé : aucun envoi réel, aucun fournisseur d'e-mail. `net/smtp` ne connaît que l'authentification PLAIN et CRAM-MD5 : les fournisseurs qui exigent LOGIN ou OAuth ne marcheront pas sans travail de plus (la tâche 2 ajoute LOGIN).

## Review Focus

- Démarrage : tout est muet pendant la première minute ; aucune fausse alerte après une mise à jour, une restauration ou un redémarrage de la machine.
- Ligne Internet coupée : des dizaines de sites peuvent échouer d'un coup, et rien ne part. Au retour, un seul message, juste.
- Horloge qui saute, machine mise en veille : pas de rafale d'alertes ni de rappels.
- Site modifié, désactivé ou supprimé pendant une alerte ; connecteur retiré : l'alerte se ferme sans message « réparé » trompeur.
- Saisies hostiles : saut de ligne dans un nom ou une adresse (en-têtes d'e-mail et HTTP), webhook qui redirige, répond sans fin ou jamais.
- Cent sites, tous en panne : durée d'un tour de vérification et nombre de connexions ouvertes.

---

### Tâche 1 : le suivi des problèmes

**Files:** Create `internal/alert/{alert,tracker,text}.go`, `internal/store/alerts.go`, `internal/store/migrations/0011_alerts.sql`, et tests.

**Interfaces — Produces:**

- `alert.Kind` : `connector`, `target`, `certificate`, `errors`, `waf`, `config`, `crowdsec`, `disk`.
- `alert.Problem{Kind Kind; Subject string; Count int; Detail string}` : ce qu'une sonde voit maintenant. `Subject` est un domaine ou un nom de connecteur ; `Detail`, un code traduisible.
- `alert.Alert{ID int64; Problem; Since, Told, Ended time.Time; Unstable bool}`.
- `alert.Tracker`, `NewTracker(rules map[Kind]Rule, open []Alert)`, `Observe(now time.Time, seen []Problem, watched func(Problem) bool) (message *Message)` ; `Rule{Open, Close time.Duration}`.
- `alert.Message{New, Again, Solved []Alert}`, `Message.Text(lang string) (title, body string)`.
- `store.AlertSettings{Lang; Off []Kind; IgnoredHosts []int64; WAFThreshold int; Email, Ntfy, Webhook, Heartbeat; Version int}`, une ligne ; table `alerts`.

- [ ] **Step 1 :** `TestTracker`, à l'horloge simulée, un cas par ligne du choix 1 : rien avant le délai, un message après, un seul, puis « réparé ».
- [ ] **Step 2 :** `TestTrackerQuiet` : choix 4 et 5 ; un problème instable ; vingt problèmes la même minute donnent un message ; saut d'horloge de 8 h sans rafale.
- [ ] **Step 3 :** `TestTrackerRestart` : alertes ouvertes relues, pas de second message ; site supprimé : fermée en silence.
- [ ] **Step 4 :** `TestText` : FR et EN, singulier et pluriel, aucun saut de ligne dans le titre ; `TestMigrateAlerts` : base en version 10, tous canaux éteints. Commit `feat: track problems`.

### Tâche 2 : les canaux

**Files:** Create `internal/alert/{channel,smtp,ntfy,webhook,heartbeat}.go`, et tests.

**Interfaces — Produces:** `alert.Channel interface{ Send(ctx context.Context, title, body string, m *Message) error }` ; `SendError{Code string}` (`auth`, `refused`, `tls`, `timeout`, `unreachable`, `rejected`).

- [ ] **Step 1 :** `TestSMTP` contre un faux serveur : TLS, STARTTLS, PLAIN et LOGIN, plusieurs destinataires, accents dans le titre et le texte ; refus d'envoyer un mot de passe en clair ; serveur qui n'offre pas STARTTLS.
- [ ] **Step 2 :** `TestNtfy` : titre, texte, priorité haute pour une panne et normale pour un retour, jeton d'accès. `TestWebhook` : JSON stable et documenté (`status`, `kind`, `subject`, `since`, `title`, `text`), en-tête `Authorization` facultatif.
- [ ] **Step 3 :** redirections non suivies, 64 Kio de réponse lus au plus, délai de 15 s, certificat vérifié ; aucune erreur ne contient l'adresse complète ni un secret.
- [ ] **Step 4 :** un envoi raté est repris après 1, 5 puis 15 min, puis toutes les heures pendant un jour. Entre-temps, les messages en attente fusionnent en un seul, à jour. Commit `feat: send alerts by e-mail, ntfy and webhook`.

### Tâche 3 : les sondes

**Files:** Create `internal/alert/{probes,service}.go`, `internal/logs/recent.go`, et tests. Modify `internal/api/certificates.go` (calcul extrait), `internal/waf/events.go`, `cmd/gatewarden/main.go`.

- [ ] **Step 1 :** `TestTargets` : connexion de 5 s au plus, 16 à la fois, sites désactivés ou exclus ignorés ; une cible commune à plusieurs sites n'est jointe qu'une fois ; à travers un connecteur, un connecteur absent n'accuse pas la cible.
- [ ] **Step 2 :** `TestRecent` : compteur par site et par minute, 10 minutes glissantes, mémoire bornée quel que soit le nombre de noms demandés ; blocages du pare-feu en mode blocage seulement.
- [ ] **Step 3 :** certificats, CrowdSec, disque, configuration refusée. Une sonde qui échoue elle-même ne crée ni ne ferme d'alerte.
- [ ] **Step 4 :** `TestService` : un tour par minute, jamais deux à la fois ; arrêt en moins d'une seconde ; « signe de vie » coupé si le tour n'aboutit plus. Mesurer un tour avec 100 cibles muettes. **Objectif : moins de 45 s, et aucun effet visible sur le débit des sites.** Commit `feat: watch sites, connectors and certificates`.

### Tâche 4 : l'API et la page « Alertes »

**Files:** Create `internal/api/alerts.go`, `web/src/pages/Alerts.svelte`, `web/src/components/AlertChannel.svelte`, et tests. Modify `router.go`, `Layout.svelte`, `App.svelte`, `Dashboard.svelte`, `api.ts`, locales.

| Route | Rôle |
|---|---|
| `GET /api/alerts` | alertes en cours et historique |
| `GET`, `PUT /api/alerts/settings` | réglages ; un secret n'en ressort pas, on sait seulement s'il existe |
| `POST /api/alerts/test` | envoie un essai par un canal, réglages non encore enregistrés compris |

- [ ] **Step 1 :** `TestAlertSettings` : un secret enregistré ne sert que vers le même serveur ; modification concurrente refusée ; 401 sans session ; secrets absents des réponses, des journaux et du journal des changements.
- [ ] **Step 2 :** page « Alertes », sous « Observer » : en cours, historique, puis réglages (canaux, ce qui alerte, sites exclus, langue). Sans canal, la page dit que personne ne sera prévenu.
- [ ] **Step 3 :** « Envoyer un essai » : message de réussite, ou la cause en clair (« mot de passe refusé », « port fermé », « certificat non valide »).
- [ ] **Step 4 :** tableau de bord : cibles qui ne répondent plus, et un lien si aucun canal n'est réglé. Commit `feat: alerts page`.

### Tâche 5 : documentation et vérification d'ensemble

**Files:** Modify `README.md`, `CHANGELOG.md`, `docs/installation.md`, `docker-compose.yml` (version `0.7`), `test/e2e/*`, `test/browser/*`, `test/upgrade/check.sh`.

- [ ] **Step 1 :** guide « Être prévenu » : un exemple complet par canal, le format du webhook, le signe de vie, et les limites (choix 2 et 8). Dire que passer de `0.6` à `0.7` demande de changer la version dans le fichier Compose.
- [ ] **Step 2 :** E2E `TestAlerts`, avec de vrais Mailpit et ntfy : cible arrêtée → e-mail et notification ; relancée → « réparé » ; connecteur coupé → un seul message ; Gatewarden redémarré pendant la panne → pas de second message. Délais raccourcis par une variable réservée aux essais.
- [ ] **Step 3 :** mise à jour et restauration depuis la 0.6.5 : aucun canal actif, aucune connexion sortante de plus.
- [ ] **Step 4 :** Chromium à 1440 et 1024 px, au clavier aussi ; suites complètes, deux plateformes. Commit `docs: describe alerts`, puis relecture indépendante de la branche.

## À vérifier par l'auteur

- Votre fournisseur d'e-mail : le bouton d'essai suffit. Beaucoup exigent un « mot de passe d'application ».
- Une vraie panne : arrêter un service, attendre trois minutes, le relancer.

## Hors de ce plan

- Discord, Slack, Telegram, SMS : ntfy ou un webhook passant par n8n ou Home Assistant les couvrent en attendant.
- Vérifier la réponse HTTP d'une cible (code, texte attendu) ou son temps de réponse.
- Plusieurs destinataires avec des règles différentes, plages horaires de silence.
- Sauvegardes automatiques et double authentification : plans suivants. La panne d'une sauvegarde deviendra un type d'alerte.
