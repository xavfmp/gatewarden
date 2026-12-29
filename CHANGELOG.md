# Versions

Gatewarden suit la forme `X.Y.Z`. Tant que `X` vaut 0, une version `0.Y.0` peut
demander une action, décrite ici ; une version `0.Y.Z` corrige ou ajoute sans rien demander.

## 0.9.7 (2026-12-29)

- **Adresses jamais bannies :** page « Sécurité », une liste d'adresses et de plages que CrowdSec ne
  refuse sur aucun site. « Toujours autoriser », sur une adresse bannie, la débloque aussitôt.
- **Chemins ignorés par CrowdSec :** dans la fiche d'un site, onglet « Sécurité », les requêtes sous ces
  chemins ne peuvent plus faire bannir une adresse. Pour Seafile, `/seafhttp/` : une grosse
  synchronisation ressemble à l'aspiration d'un site.
- **Connecteurs :** restaurer une sauvegarde d'une autre installation pendant qu'un connecteur
  échangeait des données pouvait faire redémarrer Gatewarden. Un connecteur qu'on arrête pouvait
  aussi se terminer sur une erreur. Corrigé dans les deux programmes.
- **Journal d'activité :** la création et le retrait du jeton de supervision s'y lisent en clair.

La base change de forme : pour revenir à une version d'avant, il faut restaurer une sauvegarde.

## 0.9.6 (2026-12-27)

- **Supervision par un autre outil :** Prometheus, Grafana, Uptime Kuma, Home Assistant… peuvent lire
  `/metrics` et `/api/v1/status`, en lecture seule, avec un jeton créé en bas de la page
  « Alertes ». Désactivée au départ. Rien sur les visiteurs n'y figure.

La base change de forme : pour revenir à une version d'avant, il faut restaurer une sauvegarde.

## 0.9.5 (2026-12-27)

- **Chemins sans pare-feu :** dans la fiche d'un site, onglet « Sécurité », des chemins peuvent
  échapper au pare-feu applicatif, par exemple `/seafhttp/` pour les envois de Seafile. Le reste
  du site reste protégé.

La base change de forme : pour revenir à une version d'avant, il faut restaurer une sauvegarde.

## 0.9.4 (2026-12-27)

Relecture indépendante de la 0.9.3 et mise à jour du pare-feu. La mise à jour est conseillée.

- **Pare-feu applicatif :** Coraza 3.9.0 et règles OWASP 4.32.0, qui corrigent des failles : règles
  contournables, mémoire et temps de calcul excessifs.
- **Espace disque :** la place gardée libre compte aussi la seconde copie que le pare-feu fait d'un envoi,
  et les envois simultanés. Un refus pour manque de place n'est plus attribué au pare-feu.
- **Connexion à l'administration :** derrière Gatewarden, la limite d'essais vaut par réseau IPv6
  et non plus par adresse. Un stream vers l'interface est refusé, même si un proxy est accepté.
  Les essais ratés d'une session ne bloquent plus les autres sessions du compte.
- **Connexion des membres :** un nom d'annuaire saisi avec un accent n'est plus bloqué après
  vingt connexions réussies dans l'heure.
- **WebSocket :** une demande qui nomme deux protocoles ne passe plus qu'en WebSocket.
- **Sauvegardes :** en SFTP, un dossier de dizaines de milliers de fichiers ne fait plus échouer la
  sauvegarde. Une destination lente à effacer ou un fichier spécial ne bloque plus les autres.
- **Démarrage :** avec les droits réduits du nouveau fichier Compose, Gatewarden démarre aussi quand la
  base appartient à un autre utilisateur.
- **Image :** correctifs de sécurité d'Alpine.

**À faire :** si vous avez créé un stream TCP vers l'interface d'administration, supprimez-le. Si
vous avez repris `cap_add` de la 0.9.3, ajoutez-y `FOWNER`.

## 0.9.3 (2026-12-26)

Corrections issues d'un audit de sécurité de tout le projet. Aucune faille critique ou élevée
n'a été trouvée ; la mise à jour est conseillée.

- **Pare-feu applicatif :** des envois de fichiers jamais terminés pouvaient remplir le disque.
  Ils sont refusés quand il reste moins de 1 Gio.
- **Accès :** la session des membres n'est plus transmise à un site public qui reprend l'ancien
  nom de la page de connexion ; changer ce nom déconnecte tout le monde. Sur un site réservé ou
  protégé par le pare-feu, seul WebSocket peut changer de protocole. Un membre ne peut plus cacher son
  nom à la cible. Les variantes d'un nom (accents, pleine chasse) partagent leur limite d'essais.
- **Cibles :** elles reçoivent la vraie adresse du visiteur dans `X-Real-IP` ; `Forwarded`,
  `X-Original-URL` et `X-Rewrite-URL` ne passent plus.
- **Connecteurs :** saturer un site ou un stream ne coupe plus les autres du même connecteur, et
  une cible muette rend sa place cinq minutes après le départ du visiteur.
- **Sauvegardes :** une destination malveillante ne peut plus épuiser la mémoire, ni un lien posé
  dans le dossier partagé faire écraser la base.
- **Administration :** derrière Gatewarden lui-même, la limite d'essais vaut par visiteur, le
  journal donne la bonne adresse et le cookie est réservé au HTTPS. Les essais d'un inconnu ne
  bloquent plus un administrateur connecté.
- **Mise à jour des pays :** un fichier piégé ne peut plus saturer la mémoire.
- `deploy/.env.example` installait la version 0.6 au lieu de la 0.9.
- Les fichiers Compose retirent au conteneur les droits dont il n'a pas besoin.

**À faire :** si votre `.env` vient de l'exemple, vérifiez que `GATEWARDEN_VERSION` vaut `0.9`.
Pour profiter de tout sur les connecteurs, mettez aussi à jour leur image.
**Facultatif :** reprenez `security_opt`, `cap_drop` et `cap_add` du nouveau fichier Compose.

## 0.9.2 (2026-12-25)

- Deux connecteurs lancés avec le même jeton sont toujours signalés. Une fois sur vingt environ,
  l'avertissement ne venait jamais ; plus rarement, relancer un connecteur plusieurs fois de
  suite l'affichait à tort.
  Mettre à jour Gatewarden suffit, pas les connecteurs.

Rien à changer dans votre fichier Compose s'il indique `0.9`.

## 0.9.1 (2026-12-25)

- **Pays des visiteurs** : il s'affiche à côté de l'adresse dans « Requêtes », « Sécurité » et
  « Statistiques », qui classe aussi les pays. « Plus de filtres » permet d'en chercher un seul.
- Le pays se déduit de l'adresse sur votre machine, avec une base livrée dans l'image : aucune
  adresse n'est envoyée ailleurs. Les requêtes déjà enregistrées ont le leur aussi.
- **Mise à jour mensuelle des pays**, facultative : « Requêtes », « Réglages ». Gatewarden télécharge
  alors la base gratuite de DB-IP, sans redémarrer. Décochée au départ.

Rien à changer dans votre fichier Compose s'il indique `0.9`. La base de données ne change pas :
revenir à 0.9.0 reste possible.

## 0.9.0 (2026-12-25)

- **Double authentification** des administrateurs, facultative : après le mot de passe, la
  connexion demande un code de votre téléphone. Dix codes de secours servent si vous le perdez.
  Elle se configure dans « Mon compte » et peut être exigée de tous.
- Avec elle, le code est redemandé partout où le mot de passe l'est : sauvegardes,
  restauration, changement de mot de passe, effacement des requêtes.
- **Ajouter ou supprimer un administrateur** redemande votre mot de passe.
- `gatewarden disable-2fa` la retire depuis la machine, sans téléphone ni code de secours.

**À faire :** passer de `0.8` à `0.9` dans votre fichier Compose, ou dans `GATEWARDEN_VERSION`.
Vous vous connectez comme avant tant que vous n'avez rien activé.

**À savoir :** un script qui ajoute ou supprime des administrateurs par l'API doit maintenant
envoyer le mot de passe. La base de données change : pour revenir à 0.8.0, il faut une sauvegarde
faite avant.

## 0.8.0 (2026-12-25)

- **Sauvegardes automatiques** : chaque nuit, une sauvegarde chiffrée est faite, relue, puis
  copiée vers une autre machine par SFTP (comme `scp`), un stockage S3, un dossier WebDAV
  (Nextcloud) ou un dossier monté (NAS), à votre choix, à plusieurs si vous voulez. Les anciennes
  copies sont triées : 7 jours, 4 semaines et 6 mois, réglables.
- La page « Sauvegarde » montre la dernière réussite et la cause d'un échec, liste les copies et
  permet de les télécharger. Une alerte part après 30 heures sans réussite.

**À faire :** passer de `0.7` à `0.8` dans votre fichier Compose, ou dans `GATEWARDEN_VERSION`.
Rien n'est sauvegardé tout seul tant que vous n'avez rien réglé ; une ligne `cron` marche toujours.

**À savoir :** la phrase secrète des copies automatiques est enregistrée sur le serveur. Notez-la
ailleurs. La base de données change : pour revenir à 0.7.0, il faut une sauvegarde faite avant.

## 0.7.0 (2026-12-25)

- **Alertes** : Gatewarden prévient par e-mail, sur téléphone avec ntfy, ou par webhook quand
  un site ne répond plus, qu'un connecteur est muet, qu'un certificat est en échec, qu'un site
  répond trop d'erreurs, que le pare-feu bloque une vague de requêtes, ou que le disque est
  presque plein. Un message suit quand c'est réglé. La nouvelle page « Alertes » montre les
  problèmes en cours et passés, et permet d'essayer chaque envoi.
- **Signe de vie** : un service extérieur peut vous prévenir quand la machine entière tombe.
- Tableau de bord : une cible qui ne répond plus figure dans ce qui demande une action.

**À faire :** passer de `0.6` à `0.7` dans votre fichier Compose, ou dans `GATEWARDEN_VERSION`.
Sans cela, vous restez en 0.6. Aucun message ne part tant que vous n'avez rien réglé.

**À savoir :** Gatewarden ouvre désormais une connexion par minute vers la cible de chaque site
activé, sans rien lui demander. Décochez « Cible qui ne répond plus » dans « Alertes » pour
l'arrêter. La base de données change : pour revenir à 0.6.5, il faut une sauvegarde faite avant.

## 0.6.5 (2026-12-25)

- Un **domaine en 404** montre une vraie page au lieu d'une réponse vide. Sa fiche permet d'en
  changer le titre et le message, ou d'écrire votre propre page HTML à partir du modèle, avec
  un aperçu. Les applications reçoivent toujours une réponse vide.

Rien à faire pour mettre à jour depuis 0.6 : vos domaines en 404 montrent la page de base. La
base de données change : pour revenir à 0.6.4, il faut une sauvegarde faite avant.

## 0.6.4 (2026-12-25)

- Pare-feu applicatif : une requête en **texte brut** (`text/plain`) n'est plus signalée pour
  son seul type. Les navigateurs annoncent ainsi les mesures d'audience de nombreux outils ;
  en mode blocage, elles étaient perdues. Leur contenu reste analysé.
- Un visiteur bloqué par le pare-feu voit une **vraie page**, claire ou sombre, en français et
  en anglais, avec sa référence. Les applications et les API reçoivent toujours le texte seul.
- Page « Sécurité » : la partie **CrowdSec** devient aussi compacte que l'autre, avec chiffres
  clés, une ligne par adresse bannie, recherche, et commande de levée du bannissement au clic.
- Page « Sécurité » : la règle des types de contenu porte un nom clair, et son conseil dit que
  ni le contenu ni l'adresse ne sont en cause.
- Le tableau de bord **se met à jour tout seul** toutes les 30 secondes, tant que sa page est
  affichée, et dit de quand datent ses chiffres.
- Page « Requêtes » : nouveau filtre **« Durée »**, pour ne voir que les réponses lentes. Le
  chiffre « Réponses lentes » du tableau de bord et des statistiques y mène d'un clic.

Rien à faire pour mettre à jour depuis 0.6. Si vous aviez écarté la règle 920420 seulement
pour cela, vous pouvez la remettre dans la fiche du site.

## 0.6.3 (2026-12-25)

- Page « Requêtes » : quand une cible ne répond pas (502, 504), le détail dit **pourquoi** :
  connexion refusée, nom introuvable, délai dépassé, certificat refusé…
- Fiche d'un site, « Requêtes gardées » : nouveau niveau « Toutes, avec les valeurs des
  paramètres », pour voir l'adresse demandée en entier. Aucun site n'y passe tout seul : ces
  valeurs contiennent souvent des jetons ou des mots de passe.
- Page « Sécurité » plus courte : chiffres clés, tableau d'une ligne par adresse demandée
  (une caméra ou un robot qui insiste n'en prend qu'une), tri entre bloquées et observées.
  Règles, conseils et dernières requêtes s'ouvrent d'un clic.
- La page « Requêtes » disait que ces valeurs n'étaient jamais enregistrées. Les journaux du
  conteneur et celui que lit CrowdSec les contenaient déjà : la documentation le dit.

Rien à faire pour mettre à jour depuis 0.6. Revenir ensuite à une version plus ancienne
rendrait la page « Requêtes » et les statistiques indisponibles, sans gêner les sites ; un
site au nouveau niveau n'aurait plus que ses statistiques.

## 0.6.2 (2026-12-25)

- Pare-feu applicatif : l'option des envois binaires d'un site couvre aussi les **images,
  vidéos et sons** envoyés tels quels, par exemple par une caméra. Comme pour les autres
  envois binaires, leur contenu n'est alors ni analysé ni limité en taille ; l'adresse et
  les en-têtes le restent. Un site où l'option est déjà cochée en profite aussitôt.
- L'en-tête `Expect: 100-continue`, normal avant un gros envoi, n'est plus signalé.
- Page « Sécurité » : type de contenu de chaque requête signalée, et conseil adapté.

Rien à faire pour mettre à jour depuis 0.6. Si vous aviez écarté des règles à cause de ces
envois, vous pouvez les remettre dans la fiche du site.

## 0.6.1 (2026-12-24)

- Installation en **un seul fichier** : `deploy/docker-compose.yml` réunit Gatewarden,
  CrowdSec et IPv6 ; streams et connecteurs s'y activent en retirant des `#`. Les fichiers
  séparés restent disponibles.
- Pages « Streams » et « Connecteurs » : la marche à suivre pour ouvrir les ports couvre
  les deux façons d'installer.

Rien à faire pour mettre à jour depuis 0.6.0.

## 0.6.0 (2026-12-24)

- Tableau de bord refait : grand graphique du trafic sur 24 heures, 7 ou 30 jours, comparé à
  la période d'avant ; erreurs, refus, lenteurs et données envoyées, avec leur tendance ;
  sites les plus demandés ; liste « À traiter » qui réunit certificats, connecteurs muets et
  sites en échec.
- Hôtes, streams, connecteurs, membres et autres listes en tableaux. Celle des hôtes
  proxy montre protection, trafic, erreurs et certificat de chaque site.
- Statistiques sur deux colonnes, menu rangé par usage, logo et icône d'onglet.
- Pied de page : version, licence, code source et lien vers le projet sur GitHub.
- L'administration vise maintenant un ordinateur (fenêtre d'au moins 1024 pixels). Sur
  téléphone, elle s'affiche en réduction. Les pages de vos membres ne changent pas.

Rien à faire pour mettre à jour depuis 0.5.

## 0.5.0 (2026-12-24)

- Services d'autres machines : un **connecteur**, petit conteneur lancé là-bas, appelle
  Gatewarden et joint les services à sa demande. Aucun port à ouvrir sur la machine
  distante, aucun droit particulier. Le fichier à lancer est donné par la page
  « Connecteurs ». Voir [Publier un service d'une autre
  machine](docs/installation.md#publier-un-service-dune-autre-machine).
- Sites et streams : « Où est la cible ? », et un bouton pour essayer la cible à travers le
  connecteur.
- Seconde image publiée : `ghcr.io/xavfmp/gatewarden-connector`.

Rien à faire pour mettre à jour depuis 0.4 : aucun port de plus n'est ouvert tant que vous
n'ajoutez pas `docker-compose.connectors.yml`. Revenir en 0.4 ensuite demande de restaurer
une sauvegarde faite avant la mise à jour.

## 0.4.0 (2026-12-24)

- **Les requêtes de tous les sites sont maintenant enregistrées**, adresse du visiteur
  comprise : 30 jours et 500 Mio au plus. Pour l'éviter, choisissez « Statistiques
  seulement » ou « Aucune » dans la fiche de chaque site ; durée, place et adresses
  abrégées se règlent dans la page « Requêtes ». Voir
  [ce que vous devez à vos visiteurs](docs/installation.md#données-des-visiteurs).
- Page « Requêtes » : recherche par site, code, adresse, membre, date ou texte, suivi en
  direct, et raison de chaque refus.
- Page « Statistiques » : requêtes, erreurs, refus, données envoyées et classements, sur
  24 heures à 12 mois. Requêtes et erreurs du jour au tableau de bord.

Rien d'autre à faire pour mettre à jour depuis 0.3. Revenir en 0.3 ensuite demande de
restaurer une sauvegarde faite avant la mise à jour.

## 0.3.0 (2026-12-24)

- Sites réservés à des membres : page de connexion unique pour tous les domaines, groupes,
  passkey exigée si vous le voulez, chemins ouverts pour les applications.
- Membres gérés dans l'interface, sans autre service : invitation par lien, passkeys,
  mots de passe, « Mon compte ».
- Annuaire LDAP en option (LLDAP, OpenLDAP, Active Directory).

Rien à faire pour mettre à jour depuis 0.2 : tous les sites restent publics. Revenir en
0.2 ensuite demande de restaurer une sauvegarde faite avant la mise à jour.

## 0.2.0 (2026-12-24)

- Pare-feu applicatif (WAF) par site : désactivé, en observation ou bloquant, avec
  les règles OWASP CRS. Page « Sécurité » : requêtes signalées, et exceptions en un
  clic.
- CrowdSec en option (`docker-compose.crowdsec.yml`) : chaque site choisit de refuser
  les adresses bannies.
- Avertissements au tableau de bord quand CrowdSec ne protège plus.

Rien à faire pour mettre à jour depuis 0.1 : les deux protections sont désactivées
sur les sites existants.

## 0.1.0 (2026-12-24)

Première version publiée.

- Hôtes proxy, redirections, domaines en 404, streams TCP et UDP.
- HTTP/1.1, HTTP/2 et HTTP/3 ; certificats Let's Encrypt (HTTP ou DNS chez 22
  fournisseurs), internes ou importés.
- Sauvegarde chiffrée et restauration, depuis l'interface ou en ligne de commande.
- Plusieurs administrateurs, journal des changements, interface en français et en
  anglais.
