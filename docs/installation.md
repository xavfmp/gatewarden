# Installer Gatewarden

**Français** · [English](installation.en.md)

Version 0.9, jeune : à réserver aux essais.

## Prérequis

- Docker avec `docker compose` ; x86_64 ou ARM64. CrowdSec demande Compose 2.23.1 ou
  plus récent (`docker compose version`).
- Ports libres : 80/TCP, 443/TCP, 443/UDP (HTTP/3) et 81/TCP.
- Pour les certificats Let’s Encrypt : un nom de domaine qui pointe vers la
  machine, avec le port 80 ou 443 joignable depuis Internet.

## Démarrer

Deux façons d'installer, au choix. Elles lancent la même image,
`ghcr.io/xavfmp/gatewarden`.

### Un seul fichier (conseillé)

Avec CrowdSec et IPv6. Demande Docker 27 ou plus récent. Dans un dossier vide :

```sh
base=https://raw.githubusercontent.com/xavfmp/gatewarden/main/deploy
curl -fsSo docker-compose.yml "$base/docker-compose.yml"
curl -fsSo .env "$base/.env.example"
chmod 600 .env
sed -i "s/^GATEWARDEN_CROWDSEC_KEY=.*/GATEWARDEN_CROWDSEC_KEY=$(openssl rand -hex 32)/" .env
```

Lisez `.env` : l'adresse de l'administration s'y règle. Puis passez à
[« Lancer »](#lancer). Vos applications rejoignent le réseau Docker `gatewarden`, sans
publier de port ; l'exemple est à la fin de `docker-compose.yml`.

Dans la suite de cette page, `COMPOSE_FILE` ne vous concerne pas : CrowdSec est déjà là, et
les ports des streams ou des connecteurs s'ouvrent en retirant les `#` des lignes prévues.

### Plusieurs fichiers

Récupérez ce dépôt : `docker-compose.yml` ne lance que Gatewarden, et chaque
`docker-compose.….yml` ajoute une fonction.

Pour construire l'image vous-même, créez un fichier `.env` à côté de
`docker-compose.yml` avec
`COMPOSE_FILE=docker-compose.yml:docker-compose.build.yml`, et ajoutez `--build` à
la commande suivante. Passer de l'une à l'autre garde vos données.

### Lancer

```sh
docker compose up -d
```

Au premier démarrage, un jeton d'initialisation s'affiche dans les journaux :

```sh
docker compose logs gatewarden
```

Ouvrez http://127.0.0.1:81, saisissez le jeton, puis créez le compte
administrateur (mot de passe de 12 caractères au moins). Il n'y a aucun mot de
passe par défaut. Un nouveau jeton est tiré à chaque démarrage tant qu'aucun
compte n'existe.

![Premier écran de Gatewarden : jeton d'initialisation, adresse e-mail et mot de passe du compte administrateur](screenshots/setup.fr.webp)

## Plusieurs administrateurs

La page « Utilisateurs » permet d'en ajouter et d'en retirer. Tous ont les mêmes
droits ; personne ne peut supprimer son propre compte. Ajouter ou supprimer un compte
redemande votre mot de passe. Pour donner accès à un site sans
donner accès à l'administration, ajoutez plutôt un [membre](#réserver-un-site-à-des-personnes).

## Double authentification

Facultative. Après le mot de passe, la connexion demande un code à six chiffres donné par votre
téléphone : un mot de passe volé ne suffit plus. Elle ne concerne que l'administration ; les
[membres](#réserver-un-site-à-des-personnes) ont les passkeys.

1. Installez une application d'authentification : Aegis, Google Authenticator, Bitwarden,
   1Password…
2. Cliquez sur votre adresse dans le menu, puis « Configurer » : scannez le QR code
   et saisissez le code affiché par l'application.
3. **Notez les dix codes de secours** ailleurs que sur ce téléphone. Chacun remplace un code,
   une seule fois. Ils ne seront plus jamais affichés ; vous pourrez les refaire.

![Carte « Double authentification » avec le QR code à scanner et le champ du code à six chiffres](screenshots/2fa.fr.webp)

Le code est ensuite redemandé partout où le mot de passe l'est : sauvegarder, restaurer, changer
de mot de passe, gérer les administrateurs, effacer les requêtes. **Un code ne sert qu'une
fois** : pour deux de ces actions de suite, attendez le suivant, 30 secondes au plus.

Après cinq codes refusés à la connexion, ceux de ce compte sont bloqués pendant 15 minutes ; ses
sessions déjà ouvertes gardent tous leurs droits. Le « Journal » le note, avec l'adresse.

**Vos codes sont bloqués, ou le journal le dit, sans que vous vous soyez trompé ?** Quelqu'un a
votre mot de passe. Changez-le dans « Mon compte », ou depuis la machine avec
[`reset-password`](#mot-de-passe-oublié) : le blocage tombe avec l'ancien. Gardez surtout la
double authentification, c'est elle qui l'arrête.

**L'exiger de tous :** page « Utilisateurs », une fois que vous l'avez vous-même. Qui ne l'a pas
devra l'activer avant toute autre chose.

### Téléphone perdu ou changé

- **Nouveau téléphone :** désactivez-la dans « Mon compte », puis configurez-la de nouveau.
- **Téléphone perdu :** à la connexion, « Utiliser un code de secours », puis la même chose, avec
  un second code de secours.
- **Ni téléphone, ni code de secours :** un autre administrateur peut la désactiver pour vous,
  page « Utilisateurs ». Sinon, depuis la machine, serveur en marche :

```sh
docker compose exec gatewarden gatewarden disable-2fa adresse@exemple.fr
```

Le mot de passe ne change pas, et les sessions du compte sont fermées. `reset-password` ne
retire pas la double authentification.

**Tous les codes sont refusés ?** L'horloge du serveur ou celle du téléphone est fausse. Le
message montre l'heure du serveur : plus de 30 secondes d'écart suffisent. Réglez
l'heure de la machine.

### Ce qu'elle ne protège pas

- **La session, sur un réseau en HTTP.** Qui écoute votre réseau local peut voler une session
  déjà ouverte, sans mot de passe ni code. Seul HTTPS ou un tunnel l'empêche : voir
  [Exposer l'interface](#exposer-linterface-au-réseau-local).
- **La machine elle-même.** Qui lit `/data` y trouve la clé de la double authentification, comme
  celles des certificats, et peut la retirer.
- **Une ancienne sauvegarde.** Restaurer une sauvegarde faite avant l'activation la retire. Une
  sauvegarde faite depuis la garde, avec les codes de secours d'alors.

## Mot de passe oublié

Depuis la machine, serveur en marche :

```sh
docker compose exec gatewarden gatewarden reset-password adresse@exemple.fr
```

Saisissez le nouveau mot de passe, ou validez sans rien saisir pour en générer
un. Les sessions du compte sont fermées. Pour le changer quand vous le
connaissez, cliquez sur votre adresse dans l'interface.

## Ajouter un site

« Hôtes proxy » puis « Ajouter un hôte » : noms de domaine, adresse et port de la
cible, certificat (onglet SSL). Si la cible est un autre conteneur, mettez-le sur
le même réseau Docker que Gatewarden et indiquez son nom.

![Fiche d'un nouvel hôte, onglet « Détails » : nom de domaine, adresse et port de la cible](screenshots/host-new.fr.webp)

## Protéger un site

Deux protections, désactivées par défaut, se règlent dans la fiche de chaque site,
onglet « Sécurité ».

![Fiche d'un site, onglet « Sécurité » : pare-feu réglé sur « Bloquer », limites de taille et règles écartées](screenshots/host-security.fr.webp)

### Pare-feu applicatif (WAF)

Il compare chaque requête aux règles OWASP CRS : injections SQL, scripts, accès aux
fichiers du serveur… Il peut se tromper : commencez en observation.

1. Choisissez « Observer sans bloquer » et utilisez le site normalement quelques jours. Rien n'est
   refusé par le pare-feu.
2. La page « Sécurité » montre ce qui aurait été bloqué, une ligne par adresse demandée :
   cliquez dessus pour voir les règles et les dernières requêtes. Si elles étaient
   normales, « Écarter » retire une règle, pour ce site seulement.
3. Quand il ne reste que de vraies attaques, passez à « Bloquer ». Un visiteur bloqué
   voit une référence : cherchez-la dans la page « Sécurité ».

![Page « Sécurité » : requêtes bloquées et observées, avec le site, la raison et l'adresse](screenshots/security.fr.webp)

Avant d'activer :

- **Débit :** une requête analysée coûte environ dix fois plus de processeur au
  proxy. Sur la machine d'essai, il passe de 20 000 à 1 900 requêtes par seconde.
  Laissez-le désactivé sur un site à très fort trafic.
- **API, Nextcloud, WebDAV, registre d'images :** cochez « Autoriser PUT, PATCH et
  DELETE » et « Autoriser les envois binaires bruts, images, vidéos et sons ». Le contenu
  de ces envois n'est ni analysé ni limité en taille ; l'adresse et les en-têtes le sont
  toujours. WebDAV et
  CalDAV utilisent d'autres méthodes (`PROPFIND`…) : écartez la règle 911100. S'il
  reste des blocages, gardez l'observation.
- **Caméra ou appareil qui envoie des images :** même option. Sans elle, le pare-feu lit
  l'image comme du texte et croit y voir des attaques, jamais les mêmes d'une image à
  l'autre : inutile d'écarter les règles une à une. C'est à l'application qui reçoit ces
  fichiers de vérifier qui les envoie et ce qu'ils contiennent.
- **Envois bloqués sur un chemin précis :** si une application refuse de fonctionner malgré tout,
  indiquez ses « Chemins sans pare-feu », un par ligne (20 au plus). Pour Seafile :
  `/seafhttp/`, car il envoie les gros fichiers en morceaux, ce que les règles OWASP refusent.
  Rien n'est analysé ni limité en taille sous ces chemins ; la connexion demandée et CrowdSec
  s'appliquent toujours. Majuscules et minuscules comptent. Une adresse ambiguë (`..`, `//`,
  `%2F`…) reste analysée.
- **Mesures d'audience :** les navigateurs les envoient souvent en texte brut
  (`text/plain`). Ce type est accepté et son contenu analysé.
- **Données :** 1 Mio au plus par requête au départ, 16 Mio au maximum, et 5000
  valeurs par JSON ou formulaire (non réglable). En observation, au-delà, seul le
  début est analysé.
- **Fichiers envoyés par un formulaire :** 100 Mio au plus au départ, 1024 Mio au
  maximum. Ils passent par le disque de Gatewarden (`/data/tmp`) le temps de
  l'analyse. Quand il reste moins de 1 Gio libre, ces envois sont refusés (erreur 507), même
  en observation, pour garder la place de la base et des certificats ; le tableau de bord
  prévient.

### CrowdSec

CrowdSec lit le journal d'accès des sites protégés, repère les attaques répétées et
bannit leurs adresses. Il tourne dans un second conteneur, déjà prévu par le fichier
unique : cochez alors seulement la case dans la fiche des sites. Sinon, dans le fichier `.env`, à
côté de `docker-compose.yml` :

```
COMPOSE_FILE=docker-compose.yml:docker-compose.crowdsec.yml
GATEWARDEN_CROWDSEC_KEY=collez-ici-la-clé
```

Pour créer la clé :

```sh
openssl rand -hex 32
```

Puis `docker compose up -d`, et cochez « Refuser les adresses bannies par CrowdSec »
dans la fiche des sites. Le premier démarrage télécharge les règles de CrowdSec. Si
vous utilisez déjà un autre fichier Compose, par exemple pour les streams, ajoutez-le
à la même ligne, séparé par `:`.

- **Service en ligne :** coupé par défaut. Avec `GATEWARDEN_CROWDSEC_OFFLINE=false`,
  vous recevez la liste d'adresses de la communauté ; en échange, CrowdSec (la
  société) reçoit les adresses des attaquants repérés chez vous.
- **Lever un bannissement :** la page « Sécurité » donne la commande à copier pour
  chaque adresse. L'effet prend jusqu'à 15 secondes.
- **Ne plus jamais bannir une adresse :** page « Sécurité », ajoutez-la aux « Adresses jamais
  bannies », seule ou en plage (`203.0.113.7`, `203.0.113.0/24`, `2001:db8:1::/48`), 100 au plus.
  Sur une adresse déjà bannie, « Toujours autoriser » la débloque aussitôt. CrowdSec ne la refuse
  plus sur aucun site, même si la liste de la communauté la bannit ; le pare-feu et la connexion
  demandée s'appliquent toujours. N'y mettez que des adresses fixes et de confiance.
- **Application prise pour un robot :** un client de synchronisation demande des dizaines
  d'adresses par seconde, ce que CrowdSec prend pour une aspiration du site
  (`http-crawl-non_statics`). Dans la fiche du site, onglet « Sécurité », indiquez ses « Chemins
  ignorés par CrowdSec », un par ligne (20 au plus). Pour Seafile : `/seafhttp/`. CrowdSec ne voit
  plus rien de ce qui s'y passe, erreurs comprises : choisissez le chemin le plus précis possible,
  jamais une page de connexion. Une adresse déjà bannie y reste refusée, et une adresse ambiguë
  (`..`, `//`, `%2F`…) compte toujours. Ces requêtes restent dans la page « Requêtes ».
- **En panne :** vos sites restent accessibles et le tableau de bord prévient. Les
  adresses déjà bannies restent refusées jusqu'au prochain changement de
  configuration ou redémarrage.
- **Adresses des visiteurs :** derrière un autre proxy ou un CDN, tous les visiteurs
  ont la même adresse et seraient bannis ensemble : n'activez pas CrowdSec. Le tableau
  de bord prévient s'il ne voit qu'une seule adresse privée, mais pas pour un CDN.
- **Changer la clé :** CrowdSec garde l'ancienne. Après l'avoir changée dans `.env`,
  lancez `docker compose up -d`, puis
  `docker compose exec crowdsec cscli bouncers delete gatewarden`, puis
  `docker compose restart crowdsec`.
- **Journal d'accès :** adresses et pages demandées, dans le volume `logs`, pour les
  seuls sites protégés par CrowdSec. Les requêtes des adresses jamais bannies et des chemins
  ignorés n'y sont pas.

## Réserver un site à des personnes

Un site réservé demande une connexion avant de laisser passer quoi que ce soit. Les
personnes admises sont des **membres** : elles n'ont aucun accès à l'interface
d'administration, et les administrateurs ne sont pas des membres.

1. **Créez la page de connexion.** Choisissez un nom réservé à cet usage, par exemple
   `auth.exemple.fr`, et faites-le pointer vers la machine. Dans « Membres », « Créer la
   page de connexion » : saisissez ce nom et gardez un certificat Let’s Encrypt. Une
   seule page sert tous vos sites, même de domaines différents.
2. **Invitez quelqu'un.** « Ajouter un membre », puis transmettez-lui le lien affiché. Il
   sert une fois, pendant 72 heures. La personne choisit une passkey (empreinte, visage
   ou code de son appareil), un mot de passe, ou l'un puis l'autre depuis « Mon compte ».
   Vous ne connaissez jamais son mot de passe.
3. **Réservez le site.** Dans sa fiche, onglet « Accès » : tous les membres, ou certains
   groupes et membres. « Exiger une passkey » refuse les connexions par mot de passe
   seul. Un membre sans passkey peut en créer une avec son mot de passe : pour un site
   sensible, vérifiez que chacun a déjà la sienne.

![Fiche d'un site, onglet « Accès » : site ouvert au seul groupe « famille »](screenshots/host-access.fr.webp)

![Page de connexion vue par un visiteur : passkey, ou nom et mot de passe](screenshots/signin.fr.webp)

À savoir :

- **La cible doit rester privée.** Gatewarden protège le chemin qui passe par lui. Si le
  port du service est publié, n'importe qui l'atteint directement.
- **Accès perdu :** créez un nouveau lien d'invitation. En cas de vol d'un appareil,
  retirez d'abord sa passkey dans la fiche du membre : ses sessions se ferment.
- **Retirer un accès** (membre supprimé, désactivé ou sorti d'un groupe) prend effet à la
  requête suivante, sur tous les sites. Exception : une connexion WebSocket déjà ouverte
  dure 24 heures au plus ; `docker compose restart` les coupe toutes.
- **Changer le nom de la page de connexion** déconnecte tous les membres et rend inutilisables toutes les passkeys :
  elles sont liées à ce nom. Gatewarden le rappelle avant d'enregistrer.
- **Passkeys et certificat :** les navigateurs refusent les passkeys sur une page dont le
  certificat n'est pas reconnu. Avec l'autorité interne, installez-la sur chaque appareil.
- **Durée des sessions :** 24 heures sans visite, 7 jours au plus, 30 jours avec « Rester
  connecté ». Cela se règle dans « Membres ».
- **Essais de mots de passe :** 5 par adresse en 15 minutes et 20 par nom et par heure.
  Selon le réseau Docker, tous les visiteurs peuvent porter l'adresse de la passerelle :
  la limite par adresse ne s'applique donc pas aux adresses privées.
- **Limites :** les sites doivent être servis sur le port 443. Un site réservé affiché
  dans un cadre (`iframe`) d'un autre domaine ne peut pas ouvrir la connexion.
  « Se connecter avec Gatewarden » (OIDC) n'existe pas encore.
- **Page de connexion en panne :** les sites réservés répondent une erreur, jamais leur
  contenu. L'interface d'administration n'en dépend pas.

### Applications mobiles et webhooks

Une application qui n'ouvre pas de navigateur ne peut pas se connecter à la page. Dans
« Avancé », ouvrez sans connexion les seuls chemins dont elle a besoin, par exemple
`/api/`. **Tout Internet peut alors les appeler** : le service doit avoir sa propre
protection, comme un jeton. Une adresse ambiguë (`..`, `//`, caractères encodés) demande
toujours une connexion.

### Transmettre l'identité au service

Le service reçoit `Remote-User`, `Remote-Name`, `Remote-Email` et `Remote-Groups` (séparés
par des virgules). Certaines applications savent s'en servir pour ouvrir le compte
correspondant. Gatewarden retire ces en-têtes de ce qu'envoient les visiteurs, mais le
service ne doit être joignable que par Gatewarden : sinon, n'importe qui peut les écrire.
Sur un chemin ouvert sans connexion, ils sont absents.

### Annuaire LDAP (facultatif)

Si vous avez déjà un annuaire (LLDAP, OpenLDAP, Active Directory), « Membres », puis
« Régler l'annuaire ». Partez d'un modèle, saisissez l'adresse, un compte de lecture et la
base, puis essayez avec un nom avant d'enregistrer.

- Les personnes se connectent avec leur nom et leur mot de passe de l'annuaire, et
  apparaissent dans « Membres » à la première connexion. Elles peuvent ensuite ajouter une
  passkey.
- Un groupe de l'annuaire compte comme un groupe de même nom créé ici. Vous pouvez
  réserver un site à un groupe avant que quiconque ne se soit connecté : « Autres groupes ».
- Les groupes sont relus pendant les visites. Une personne retirée de l'annuaire ou d'un
  groupe perd l'accès en 10 minutes au plus, si l'annuaire répond.
- **Pour retirer l'accès à une personne de l'annuaire, désactivez-la** dans « Membres ».
  Supprimée, elle revient à sa prochaine connexion.
- Annuaire en panne : les sessions ouvertes continuent, mais aucun membre LDAP ne peut se
  connecter. Les membres créés ici ne sont pas gênés.
- À nom égal, le membre créé ici l'emporte.
- Le mot de passe du compte de lecture est enregistré en clair dans `/data`, comme les
  identifiants DNS. Donnez-lui le moins de droits possible.
- Sans chiffrement (`ldap://` sans StartTLS), les mots de passe circulent en clair : à
  réserver à un réseau Docker de la même machine.

> Seul LLDAP est essayé de bout en bout. Les réglages d'OpenLDAP et d'Active Directory
> suivent leur documentation, sans avoir été essayés.

## Suivre le trafic

Chaque requête reçue par vos sites est enregistrée, sauf réglage contraire. Deux pages
s'en servent.

**« Requêtes »** les liste, la plus récente d'abord. Une ligne s'ouvre d'un clic ; un
clic sur une adresse, un code ou un site ne garde que ses requêtes. L'adresse de la page
contient la recherche : vous pouvez l'enregistrer ou la donner à un autre administrateur.

![Page « Requêtes » : filtres, puis une ligne par requête avec le code, le site, l'adresse et le pays](screenshots/requests.fr.webp)

- **Un site répond mal :** cherchez le code `5xx`. 502 ou 504 : la cible n'a pas répondu ;
  le détail de la requête dit pourquoi (connexion refusée, nom introuvable, délai
  dépassé…). Les requêtes d'avant la 0.6.3 n'ont pas cette précision. 500 vient presque toujours de la cible : lisez ses propres
  journaux à l'heure indiquée.
- **Un visiteur est refusé :** demandez-lui son adresse ou la référence affichée, et
  cherchez-la. « Adresse bannie » vient de CrowdSec, « Pare-feu » du WAF (la règle est dans
  le détail) et « Connexion demandée » d'un site réservé.
- **Vous essayez un réglage :** « Suivre en direct », puis ouvrez le site.

**« Statistiques »** compte les requêtes, les erreurs, les refus et les données envoyées
par heure, jour ou mois, pour un site ou pour tous, et classe pays, adresses, chemins et
navigateurs.

![Page « Statistiques » : requêtes par heure sur 24 heures, erreurs, refus et données envoyées](screenshots/stats.fr.webp)

### Pays des visiteurs

Deux lettres suivent chaque adresse (`FR`, `DE`…) ; le nom du pays s'affiche au survol. Un clic
dessus dans « Requêtes » ne garde que ce pays, et « Statistiques » les classe.

- **Rien ne sort de votre machine :** la base des pays est livrée dans l'image. Elle vient de
  [DB-IP](https://db-ip.com) et change avec chaque version de Gatewarden.
- **La garder à jour :** « Requêtes », « Réglages », « Mettre à jour les pays chaque mois ». C'est
  décoché au départ, car Gatewarden appelle alors `download.db-ip.com` : DB-IP voit l'adresse de
  votre serveur, jamais celles de vos visiteurs. Le fichier reçu est vérifié ; s'il est mauvais ou
  absent, la base en place continue de servir et la même page dit pourquoi. Ce choix n'est pas dans
  les sauvegardes : cochez-le de nouveau après une restauration sur une autre machine.
- **Ce n'est pas la position du visiteur**, mais le pays déclaré pour son adresse. Un VPN, un
  hébergeur ou certains opérateurs mobiles montrent le leur. La base se trompe parfois :
  en décembre 2026, elle place au Canada une plage IPv6 de Google.
- **Pas de pays :** adresse de votre réseau local, ou inconnue de la base. Si aucun visiteur n'en
  a, Gatewarden ne voit sans doute pas leur vraie adresse, mais celle d'un autre proxy ou du
  réseau Docker.
- **Bloquer un pays** n'est pas possible.

### Ce qui est gardé

| Niveau, dans la fiche du site | Requêtes | Statistiques |
|---|---|---|
| Toutes, avec les valeurs des paramètres | oui | oui |
| Toutes, en détail (par défaut) | oui | oui |
| Statistiques seulement | non | oui |
| Aucune | non | non |

- **D'une requête :** date, site, adresse du visiteur, méthode, chemin, code, durée,
  tailles, navigateur, page d'origine et membre connecté. Des paramètres, seuls les
  **noms** sont gardés (`page?id=…`) ; ni cookie, ni contenu, ni mot de passe. Un jeton placé dans le
  chemin même (`/lien/abc123`) est en revanche visible.
- **Valeurs des paramètres :** « Toutes, avec les valeurs des paramètres » garde l'adresse
  entière (`page?id=12`), pour les requêtes à venir seulement. Ces valeurs contiennent
  souvent des jetons, des mots de passe ou des données de vos visiteurs : choisissez ce
  niveau le temps d'une recherche, puis revenez au précédent. Celles déjà enregistrées
  restent jusqu'à leur échéance, ou jusqu'à « Tout effacer ». Les adresses du portail et la
  page d'origine n'ont jamais ces valeurs.
- **Combien de temps :** 30 jours et 500 Mio au plus, soit environ un million et
  demi de requêtes. Les plus anciennes partent d'abord. Les statistiques, sans donnée sur les
  visiteurs, restent 13 mois. Tout se règle dans « Requêtes », « Réglages ».
- **Disque presque plein :** sous 512 Mio libres, le détail n'est plus enregistré ; les
  statistiques continuent et le tableau de bord prévient.
- **Sauvegardes :** les requêtes et les statistiques n'y sont **pas**. Une restauration
  laisse en place celles de la machine.
- **Site désactivé :** rien n'est gardé si son niveau n'est pas « Toutes » ; sinon ses
  requêtes sont rangées sous « Autres noms ».
- **Débit :** sur la machine d'essai, le proxy passe de 50 000 à 38 000 requêtes par
  seconde avec le détail, et à 41 000 avec les statistiques seules. S'il en arrive trop à
  la fois, des détails sont sautés, jamais les sites ralentis ; le nombre est affiché.

### Données des visiteurs

Une adresse IP est une donnée personnelle : en Europe, le RGPD vous demande d'informer vos
visiteurs de ce que vous gardez, pourquoi et combien de temps. Par exemple : « Pour la
sécurité et le dépannage, ce site enregistre pendant 30 jours les adresses IP, les pages
demandées et le navigateur. » Ce n'est pas un avis juridique.

Pour en garder moins :

- « Effacer la fin des adresses des visiteurs » : `203.0.113.7` devient `203.0.113.0`. Les
  requêtes déjà enregistrées gardent leur adresse entière jusqu'à leur échéance.
- « Tout effacer » supprime aussitôt les requêtes et les statistiques de tous les sites.
- Les erreurs que Caddy écrit dans les journaux du conteneur (`docker compose logs`) et le
  journal lu par CrowdSec contiennent toujours l'adresse entière du visiteur, et l'adresse
  demandée avec les valeurs de ses paramètres. Docker garde les premiers
  tant que le conteneur existe, sauf si vous
  [limitez leur taille](https://docs.docker.com/engine/logging/drivers/json-file/).

## Être prévenu

La page « Alertes » montre les problèmes en cours et passés. Pour recevoir un message, activez
un moyen d'envoi, cliquez sur « Envoyer un essai », puis « Enregistrer ».

![Page « Alertes » : problèmes en cours, problèmes réglés et moyens d'envoi](screenshots/alerts.fr.webp)

| Alerte | Quand |
|---|---|
| Cible qui ne répond plus | 3 connexions manquées de suite, une par minute |
| Connecteur muet | 5 minutes de silence, si un site ou un stream en dépend |
| Certificat | expiré ou bientôt expiré depuis 10 minutes ; impossible à obtenir depuis une heure |
| Erreurs d'un site | au moins 20 erreurs 5xx et 10 % des requêtes, en 10 minutes |
| Vague de blocages | 100 requêtes bloquées par le pare-feu sur un site en 10 minutes (réglable) |
| Configuration refusée | Caddy refuse la configuration enregistrée |
| CrowdSec | injoignable, ou clé refusée, depuis 10 minutes |
| Disque presque plein | moins de 1 Gio libre |
| Sauvegarde automatique en retard | 30 heures sans réussite vers une destination activée |

Un message annonce le problème, un autre qu'il est réglé, avec un rappel par jour entre les
deux. Un problème qui va et vient est dit « instable » et ne fait plus de bruit. Il part au
plus 6 messages par heure ; au-delà, les nouvelles attendent et partent ensemble.

### Par e-mail

Gatewarden passe par votre fournisseur, avec les réglages qu'il donne pour un logiciel de
messagerie. Par exemple :

| Champ | Exemple |
|---|---|
| Serveur SMTP | `smtp.exemple.fr` |
| Chiffrement et port | TLS, 465 ; ou STARTTLS, 587 |
| Identifiant et expéditeur | `alertes@exemple.fr` |
| Mot de passe | souvent un **mot de passe d'application**, à créer chez le fournisseur |

« Aucun » chiffrement ne sert qu'à un relais local sans identifiant : Gatewarden n'envoie
jamais un mot de passe en clair.

### Sur téléphone, avec ntfy

1. Installez l'application [ntfy](https://ntfy.sh) et abonnez-vous au sujet proposé par la page.
2. Gardez `https://ntfy.sh`, ou indiquez votre propre serveur et, s'il en demande un, un jeton.

Sur le serveur public, qui connaît le nom du sujet lit les messages : gardez le nom proposé,
impossible à deviner. Les messages contiennent le nom de vos sites.

### Par webhook

Gatewarden envoie une requête `POST` en JSON à l'adresse choisie, avec l'en-tête `Authorization`
s'il est rempli. Une réponse 2xx vaut réception ; les redirections ne sont pas suivies.

```json
{
  "status": "problem",
  "title": "Gatewarden : photos.exemple.fr ne répond plus",
  "text": "Le texte complet, dans la langue réglée.",
  "alerts": [
    {
      "status": "new",
      "kind": "target",
      "subject": "photos.exemple.fr",
      "detail": "refused",
      "count": 0,
      "since": "2026-12-25T10:00:00Z",
      "ended": null
    }
  ]
}
```

- `status` du message : `problem`, `solved` ou `test`. D'une alerte : `new`, `ongoing` ou
  `solved`, et `ended` donne alors l'heure de fin.
- `kind` : `target`, `connector`, `certificate`, `errors`, `waf`, `config`, `crowdsec`, `disk`
  ou `backup`.
- `detail` précise la cause : `refused`, `timeout`, `name`, `unreachable` ou `not_allowed` pour
  `target` ; `failed`, `expiring` ou `expired` pour `certificate` ; `unreachable` ou `bad_key`
  pour `crowdsec` ; un code `backup_…` (par exemple `backup_auth`, `backup_full` ou
  `backup_unreachable`) pour `backup` ; vide sinon.
- `count` : nombre d'erreurs (`errors`) ou de blocages (`waf`) en 10 minutes, Mio libres
  (`disk`) ; 0 sinon.

### Si la machine entière tombe

Gatewarden ne peut pas annoncer sa propre panne. Le « signe de vie » appelle toutes les
5 minutes l'adresse que vous donne un service placé **ailleurs** (healthchecks.io, ou Uptime
Kuma en mode « push » sur une autre machine). C'est lui qui vous alerte quand il n'entend plus
rien : réglez-y un délai d'environ 15 minutes.

### À savoir

- **Répondre n'est pas fonctionner.** Gatewarden vérifie que la cible accepte une connexion,
  pas que la page est bonne. L'alerte sur les erreurs 5xx complète, si le site a des visites.
- **Requêtes non gardées :** un site au niveau « Aucune » n'a ni alerte d'erreurs, ni alerte de
  blocages. La page « Alertes » nomme ces sites.
- **« Connecteur muet » décochée :** chacun de ses sites prévient alors pour lui-même.
- **Machine éteinte exprès :** cochez le site dans « Sites à ne pas surveiller ».
- **Message non parti :** nouvel essai après 1, 5, 15, puis toutes les 60 minutes, tant qu'il le
  faut, avec un texte tenu à jour. Un « réglé » encore en attente est perdu si Gatewarden
  redémarre. La page dit la cause du dernier échec.
- **Secrets :** mots de passe, jetons et adresses à appeler sont enregistrés en clair dans
  `/data`, et jamais réaffichés. Changer de serveur demande de les saisir à nouveau.
- **Restauration :** les réglages sont dans la sauvegarde. Une copie restaurée sur une autre
  machine enverra donc aussi des alertes, si l'ancienne tourne encore.

## Superviser avec un autre outil

Prometheus, Grafana, Uptime Kuma, Home Assistant… peuvent lire l'état de Gatewarden. En bas de la
page « Alertes », cliquez sur « Activer la supervision » et copiez le jeton : il n'est montré
qu'une fois. L'outil le présente dans l'en-tête `Authorization: Bearer <jeton>`, jamais dans
l'adresse.

![Carte de supervision activée : les deux adresses à lire et le jeton, montré une seule fois](screenshots/monitoring.fr.webp)

| Adresse | Contenu |
|---|---|
| `/metrics` | mesures au format texte de Prometheus |
| `/api/v1/status` | `ok`, ou `problem` et la liste des alertes en cours, en JSON |

Pour essayer, depuis la machine de Gatewarden :

```sh
curl -H "Authorization: Bearer VOTRE_JETON" http://127.0.0.1:81/api/v1/status
```

L'outil doit pouvoir joindre l'interface d'administration : même machine, réseau local ou VPN
(voir « Exposer l'interface au réseau local »). N'ouvrez pas l'interface à Internet pour cela.
En HTTP, le jeton circule en clair : restez sur un réseau de confiance.

### Prometheus

```yaml
scrape_configs:
  - job_name: gatewarden
    scrape_interval: 30s
    authorization:
      credentials: VOTRE_JETON
    static_configs:
      - targets: ["192.168.1.10:81"]
```

| Mesure | Étiquettes | Sens |
|---|---|---|
| `gatewarden_info` | `version` | version en service |
| `gatewarden_problems` | `kind` | alertes en cours, par sorte |
| `gatewarden_requests_total` | `site`, `code` | requêtes : `2xx`, `4xx`… ; `none` : visiteur parti avant la réponse |
| `gatewarden_refused_requests_total` | `site`, `by` | refus de `waf`, `crowdsec` ou `access` (membres) |
| `gatewarden_received_bytes_total`, `gatewarden_sent_bytes_total` | `site` | octets reçus et envoyés |
| `gatewarden_request_duration_seconds` | `site`, `le` | durées, sans les WebSocket |
| `gatewarden_certificate_expiry_timestamp_seconds` | `domain` | fin de validité du certificat |
| `gatewarden_connector_up` | `connector` | 1 si le connecteur est en ligne |
| `gatewarden_disk_free_bytes` | | place libre pour les données |
| `gatewarden_backup_last_success_timestamp_seconds` | `destination` | dernière sauvegarde automatique ; 0 : aucune |

Exemples pour Grafana : requêtes par seconde de chaque site, puis part d'erreurs 5xx.

```
sum by (site) (rate(gatewarden_requests_total[5m]))
```

```
sum by (site) (rate(gatewarden_requests_total{code="5xx"}[5m])) / sum by (site) (rate(gatewarden_requests_total[5m]))
```

### Uptime Kuma

Choisissez une sonde « HTTP(s) - JSON Query » vers `/api/v1/status`, ajoutez l'en-tête
`{"Authorization": "Bearer VOTRE_JETON"}`, avec l'expression `status` et la valeur attendue `ok`.

### À savoir

- **Compteurs :** ils repartent de zéro au démarrage de Gatewarden, ce que Prometheus sait
  gérer. Vider l'historique des requêtes n'y change rien.
- **Sites absents :** un site désactivé, ou dont les requêtes ne sont pas gardées
  (« Requêtes gardées : aucune »), n'a pas de compteurs. `_unknown` réunit les noms inconnus.
- **Problèmes :** ce sont ceux de la page « Alertes ». Une alerte décochée n'y figure pas, et un
  problème n'apparaît qu'après le même délai. La réponse reste `200` : une adresse qui ne répond
  plus veut dire que Gatewarden lui-même est arrêté.
- **Ce que voit le jeton :** les noms de vos sites, certificats et connecteurs, leur trafic et
  leurs problèmes. Ni adresse de visiteur, ni page demandée, ni réglage, et il ne peut rien
  changer. S'il fuit, « Remplacer le jeton » annule l'ancien aussitôt.
- **Stabilité :** des mesures pourront s'ajouter ; celles-ci ne changeront pas de nom.

## Rediriger ou fermer un domaine

- « Redirections » : le domaine renvoie vers une autre adresse. « Conserver le
  chemin demandé » ajoute le chemin et les paramètres : `ancien.fr/a?b=1` mène à
  `nouveau.fr/a?b=1`. Les navigateurs retiennent longtemps une redirection
  permanente (301 ou 308) : essayez d'abord avec une temporaire. Avec 301 et 302,
  un formulaire envoyé devient une simple lecture ; 307 et 308 gardent la méthode.
- « Domaines en 404 » : le domaine répond 404, avec un certificat valide. Un navigateur
  voit une page sobre, claire ou sombre ; une application, une réponse vide.
  Dans la fiche, changez son titre et son message, ou choisissez « Votre page HTML » pour
  partir du modèle et tout modifier (64 Kio au plus), avec l'aperçu sous les réglages. Une
  image se met dans le code (`data:`) ou s'appelle depuis un autre site : le domaine ne sert
  aucun fichier. N'y collez que du code de confiance, les visiteurs l'exécutent. Un nom qui
  n'a aucune fiche garde une réponse 404 vide.

![Page « Redirections » : un ancien domaine renvoyé vers le blog, chemin conservé](screenshots/redirects.fr.webp)

Un nom n'appartient qu'à une seule fiche, quelle que soit la page.

## Streams TCP et UDP

Un stream relaie un port tel quel vers un service qui n'est pas un site web : base
de données, serveur de jeu, DNS… Docker doit publier les ports à l'avance ; aucun
ne l'est par défaut.

Avec le fichier unique, retirez le `#` et l'espace qui le suit devant les deux lignes
`20000-20019` de `ports` et devant `GATEWARDEN_STREAM_PORTS`. Avec plusieurs fichiers, dans
un fichier `.env` à côté de `docker-compose.yml` :

```sh
COMPOSE_FILE=docker-compose.yml:docker-compose.streams.yml
GATEWARDEN_STREAM_PORTS=20000-20019
```

Puis appliquez ; la page « Streams TCP/UDP » permet alors d'en ajouter :

```sh
docker compose up -d
```

- La plage (100 ports au plus, ou un seul port) est publiée en TCP et en UDP, sur
  toutes les adresses de la machine. Docker ouvre ces ports même si un pare-feu
  comme `ufw` les ferme : ne publiez que ce qu'il faut. Un port publié sans stream
  ne mène nulle part.
- Le service cible voit l'adresse de Gatewarden, pas celle du visiteur : ses
  règles par adresse et ses journaux ne distinguent plus les clients.
- Un stream contourne tout ce qui protège les sites (HTTPS, pare-feu, connexion). Le service doit se protéger lui-même.
- Désactiver ou supprimer un stream refuse les nouvelles connexions ; celles déjà
  ouvertes vont jusqu'à leur fin. Pour les couper : `docker compose restart`.
- Réduire la plage n'efface rien : les streams concernés sont signalés « Port non
  publié ».
- Gatewarden refuse un stream qui mène à sa propre interface : il s'y connecte au
  moment de l'enregistrement pour la reconnaître. C'est un garde-fou, pas une
  barrière : un nom qui change d'adresse ensuite n'est pas revérifié. Si une
  version avant la 0.9.4 vous en a laissé créer un, supprimez-le : ses visiteurs échappent
  à la limite des essais de connexion.

![Page « Streams TCP/UDP » : un serveur Minecraft en TCP et un serveur Mumble en UDP](screenshots/streams.fr.webp)

## Publier un service d'une autre machine

Le service tourne ailleurs : chez vous alors que Gatewarden est sur un serveur loué, dans
un autre bureau, derrière une box sans adresse fixe. Un **connecteur** le relie : un petit
conteneur lancé près du service, qui appelle Gatewarden par un tunnel WireGuard. Il n'ouvre
aucun port, n'a besoin d'aucun droit et n'a pas accès à Docker.

### Une fois : ouvrir le port des connecteurs

Sur la machine de Gatewarden, avec le fichier unique : retirez le `#` et l'espace qui le suit
devant `"51820:51820/udp"` et devant `GATEWARDEN_WIREGUARD_PORT`. Avec plusieurs fichiers :
dans `.env` à côté de `docker-compose.yml` (si
`COMPOSE_FILE` y est déjà, complétez-la : les fichiers se séparent par « : ») :

```sh
COMPOSE_FILE=docker-compose.yml:docker-compose.connectors.yml
GATEWARDEN_WIREGUARD_PORT=51820
```

**Vérifiez d'abord que ce port est libre** : si un WireGuard tourne déjà sur cette machine, il
le prend sans doute, et Docker ne pourrait plus démarrer Gatewarden ni aucun de vos sites.
Cette commande ne doit rien afficher :

```sh
ss -lun | grep 51820
```

Sinon, choisissez un autre port, par exemple 51821 (dans `.env`, ou aux trois endroits du
fichier unique). Puis :

```sh
docker compose up -d
```

Si Docker répond « port is already allocated » ou « address already in use », Gatewarden est
arrêté : changez de port de la même façon et relancez la même commande.

Le port 51820/**UDP** doit être joignable depuis Internet : renvoyez-le vers cette machine
sur votre routeur, et ouvrez-le chez votre hébergeur s'il a un pare-feu. Il ne répond à
personne d'autre qu'à vos connecteurs.

### Pour chaque machine : lancer un connecteur

1. Page « Connecteurs », « Ajouter un connecteur » : un nom, et la première fois l'adresse
   publique de Gatewarden.
2. Enregistrez le fichier affiché sur la machine distante, sous le nom
   `docker-compose.yml`, dans un dossier vide. Il contient un secret et n'est montré
   qu'une fois.
3. Dans ce dossier : `docker compose up -d`. La page passe à « Connecté ».

![Fichier docker-compose.yml d'un nouveau connecteur, à copier ou à télécharger](screenshots/connector-file.fr.webp)

![Page « Connecteurs » : le connecteur « bureau » est connecté et sert un site](screenshots/connectors.fr.webp)

Ensuite, dans la fiche d'un site ou d'un stream : « Où est la cible ? », puis
« Derrière le connecteur … ». **L'adresse de la cible est celle que voit le connecteur.**
« Essayer » dit s'il la joint, et sinon pourquoi.

**Exemple 1 : un conteneur de la même machine.** Le connecteur doit être sur son réseau
Docker. Pour un Jellyfin lancé dans un dossier `jellyfin`, ce réseau s'appelle en général
`jellyfin_default` (`docker network ls`). À la fin du fichier du connecteur, retirez les
`#` des lignes prévues :

```yaml
    networks: [default, services]

networks:
  services:
    name: jellyfin_default
    external: true
```

puis `docker compose up -d`. Cible : `jellyfin`, port `8096`. Jellyfin n'a plus besoin de
publier son port.

**Exemple 2 : un autre appareil du réseau distant.** Rien à changer. Cible :
`192.168.1.10`, port `5000`.

**Exemple 3 : un service de la machine elle-même**, hors de Docker. Cible :
`host.docker.internal` et son port. Le service doit écouter ailleurs que sur `127.0.0.1`.

### À savoir

- Le service voit l'adresse du connecteur. Celle du visiteur est dans l'en-tête
  `X-Forwarded-For`, comme pour les autres sites ; pour un stream, elle est perdue.
- Pare-feu, CrowdSec, accès réservé et certificats fonctionnent comme pour les autres
  sites. Les certificats restent sur Gatewarden.
- **Qui administre Gatewarden peut joindre tout ce que le connecteur peut joindre**, donc
  par défaut tout son réseau. Pour le limiter, `GATEWARDEN_ALLOW` dans le fichier du
  connecteur, par exemple `"jellyfin:8096, 192.168.1.10:*"` : la limite est posée là-bas, et
  Gatewarden ne peut pas la lever.
- Un jeton par connecteur. Le même lancé à deux endroits est signalé : les deux se coupent
  l'un l'autre. Jeton perdu ou divulgué : « Nouveau jeton », l'ancien ne vaut plus rien.
- Si l'adresse publique de Gatewarden change : avec un nom de domaine, mettez seulement ce
  nom à jour ; avec une adresse IP, changez-la dans la page, puis donnez un nouveau jeton à
  chaque connecteur.
- Quand un connecteur se tait, ses sites patientent quelques secondes, puis répondent 502 ;
  le tableau de bord prévient. Tout repart seul à son retour. Un service coupé pendant un
  téléchargement ne le reprend pas.
- Si la ligne de la machine distante est saturée, par de gros téléchargements par exemple,
  de nouvelles visites peuvent recevoir une erreur 502 en attendant.
- Mettre à jour un connecteur : quand la page le demande, écrivez l'image indiquée dans son
  fichier, puis `docker compose up -d`. Pour une simple correction :
  `docker compose pull && docker compose up -d`.
- Un connecteur entretient sa connexion en permanence : une dizaine de Mo par jour.

### Il ne se connecte pas

Sur la machine distante, `docker compose logs connector` dit ce qui manque. Le plus
souvent :

- « ne répond pas » : le port UDP n'arrive pas jusqu'à Gatewarden (routeur, pare-feu de
  l'hébergeur), ou le réseau distant interdit l'UDP, comme certains réseaux d'entreprise.
- Rien ne va plus après un changement d'heure de la machine distante : si son horloge a
  reculé, Gatewarden l'ignore, par sécurité, jusqu'à ce qu'elle ait rattrapé l'ancienne
  heure. Remettez-la à l'heure, ou redémarrez Gatewarden.
- Vous avez changé `GATEWARDEN_WIREGUARD_PORT` : changez aussi le port dans l'adresse
  publique (`vpn.exemple.fr:51821`), puis donnez un nouveau jeton à chaque connecteur. Le
  port est écrit dans le jeton.

## Certificats

La page « Certificats » donne l'état et l'échéance de chaque nom. « Échec
d'obtention » affiche la raison donnée par Caddy, qui réessaie de lui-même ; les
causes habituelles sont un nom qui ne pointe pas vers la machine ou les ports 80
et 443 fermés. Après un redémarrage, un échec n'apparaît qu'au nouvel essai.

## Certificats par DNS et noms en `*.`

La validation par DNS (DNS-01) ne demande aucun port ouvert et permet les
certificats génériques comme `*.exemple.fr`.

1. Page « DNS » : « Ajouter un compte », choisissez le fournisseur et saisissez
   ses identifiants.
2. Dans la fiche d'un hôte, onglet SSL : certificat « Let’s Encrypt », puis
   « Validation du certificat » : « Par DNS : *votre compte* ».

![Fiche d'un hôte, onglet SSL : certificat Let’s Encrypt validé par DNS avec un compte OVH](screenshots/host-ssl.fr.webp)

Les noms doivent aussi pointer vers la machine (enregistrement A ou AAAA) pour
que les visiteurs l'atteignent.

Fournisseurs : acme-dns, AWS Route 53, Azure DNS, Cloudflare, deSEC,
DigitalOcean, DuckDNS, Gandi, GoDaddy, Google Cloud DNS, Hetzner, Infomaniak,
IONOS, Linode, Namecheap, Netlify, OVH, Porkbun, PowerDNS, RFC 2136 (BIND,
Knot…), Scaleway, Vultr.

Donnez au jeton le moins de droits possible, limités à la zone quand le
fournisseur le permet :

| Fournisseur | Droits |
|-------------|--------|
| OVH | Créez l'application et la clé sur la page « createToken » d'OVH, avec `GET`, `POST`, `PUT` et `DELETE` sur `/domain/zone/exemple.fr/*`. Point d'accès : `ovh-eu`, `ovh-ca` ou `ovh-us` |
| Gandi | Jeton d'accès personnel avec la gestion de la configuration technique des domaines |
| Cloudflare | Jeton d'API avec `Zone / DNS / Edit` et `Zone / Zone / Read` |
| AWS Route 53 | `route53:ListHostedZonesByName`, `ListResourceRecordSets`, `ChangeResourceRecordSets`, `GetChange` |
| Google Cloud DNS | Clé JSON d'un compte de service (seul type accepté) avec le rôle « Administrateur DNS » |
| Hetzner | Jeton de la console Hetzner (API Cloud) ; l'ancienne console DNS est fermée |
| Autres | Un jeton limité à la gestion des enregistrements DNS |

> Seule la chaîne RFC 2136 est essayée de bout en bout. Pour les autres
> fournisseurs, les réglages sont vérifiés par Caddy mais aucune émission n'a été
> essayée : commencez avec le serveur d'essai de Let’s Encrypt
> (`GATEWARDEN_ACME_CA`, ci-dessous).

Les identifiants sont enregistrés **en clair** dans `/data` (lisible par le seul
administrateur de la machine) : protégez vos sauvegardes. Ils ne sont jamais
réaffichés et sont masqués dans les journaux. Modifier un compte : laissez un
secret vide pour le conserver, ou cochez « Effacer la valeur enregistrée » s'il est
facultatif. Changer l'adresse du serveur (PowerDNS, acme-dns) oblige à ressaisir
le secret. Les accolades sont refusées dans les identifiants.

Si votre réseau intercepte les requêtes DNS et que la vérification de propagation
échoue, indiquez des résolveurs avec `GATEWARDEN_ACME_DNS_RESOLVERS`.

## Importer un certificat

Page « Certificats », « Importer un certificat » : collez ou choisissez le
certificat avec sa chaîne (`fullchain.pem`) et sa clé privée, au format PEM. La clé
ne doit pas avoir de mot de passe. Puis, dans la fiche d'un hôte, onglet SSL :
« Certificat importé ».

- Le certificat doit couvrir tous les noms de l'hôte ; `*.exemple.fr` couvre
  `app.exemple.fr`, mais ni `exemple.fr` ni `a.b.exemple.fr`.
- Gatewarden **ne le renouvelle pas**. La page signale son échéance 14 jours avant ;
  « Remplacer » met le nouveau en service sans coupure.
- La clé privée est enregistrée **en clair** dans `/data`, comme les identifiants
  DNS. Elle n'est jamais réaffichée et est masquée dans les journaux.
- Si un certificat importé cite aussi un nom servi par Let’s Encrypt sur un autre
  hôte, l'un ou l'autre peut être présenté pour ce nom.

## HTTP/3 sous forte charge

Si les journaux indiquent « failed to sufficiently increase receive buffer size »,
HTTP/3 fonctionne mais plafonne. Agrandissez les tampons UDP de la machine (pas du
conteneur), puis redémarrez Gatewarden :

```sh
printf 'net.core.rmem_max=7500000\nnet.core.wmem_max=7500000\n' | sudo tee /etc/sysctl.d/60-gatewarden.conf && sudo sysctl --system
```

## Réglages

| Variable | Rôle |
|----------|------|
| `GATEWARDEN_ACME_EMAIL` | Adresse de contact donnée à Let’s Encrypt |
| `GATEWARDEN_ADMIN_BIND` | Adresse de la machine où publier le port 81 (défaut `127.0.0.1`) |
| `GATEWARDEN_ADMIN_ALLOW_PROXY` | `true` pour accéder à l’interface à travers un reverse proxy (refusé par défaut) |
| `GATEWARDEN_ACME_CA` | Autre serveur ACME (HTTPS), par exemple celui d'essai de Let’s Encrypt : `https://acme-staging-v02.api.letsencrypt.org/directory` |
| `GATEWARDEN_ACME_DNS_RESOLVERS` | Résolveurs (séparés par des virgules) vérifiant la propagation DNS-01 |
| `GATEWARDEN_STREAM_PORTS` | Port ou plage pour les streams, avec `docker-compose.streams.yml` |
| `GATEWARDEN_WIREGUARD_PORT` | Port UDP des connecteurs, avec `docker-compose.connectors.yml` (défaut 51820) |
| `GATEWARDEN_CONNECTOR_IMAGE` | Image écrite dans le fichier des connecteurs, si vous construisez la vôtre (`docker build --target connector`) |
| `GATEWARDEN_VERSION` | Version de l'image publiée (défaut `0.9`) |
| `GATEWARDEN_ACME_CA_ROOT` | Certificat racine de ce serveur, s'il est privé : chemin dans le conteneur, où il faut monter le fichier |

## Exposer l'interface au réseau local

L'interface est en **HTTP, sans chiffrement**. Par défaut elle n'est joignable
que depuis la machine. Pour le réseau local :

```sh
GATEWARDEN_ADMIN_BIND=192.168.1.10 docker compose up -d
```

Mettez l'adresse de la machine sur ce réseau, jamais `0.0.0.0` sur une machine
exposée à Internet, et ne redirigez pas le port 81 sur votre routeur. Le mot de
passe et la session circulent en clair sur ce réseau : activez la
[double authentification](#double-authentification), pour qu'un mot de passe volé ne suffise
plus à entrer. Elle n'empêche pas de voler une session ouverte. Pour un accès distant,
passez par un tunnel SSH ou un VPN.

Gatewarden refuse par défaut les requêtes relayées par un proxy (en-têtes
`X-Forwarded-For`, `Via`…) : un hôte qui viserait le port 81 ne publie donc pas
l'interface. Si vous la placez volontairement derrière un proxy HTTPS, définissez
`GATEWARDEN_ADMIN_ALLOW_PROXY=true`. Si ce proxy est Gatewarden lui-même, la limite des
essais de connexion vaut par visiteur ; avec un autre, elle est commune à tous les siens.

Le portail et sa passkey ne protègent alors que ce qui passe par ce nom. Une application
du même réseau Docker, si elle était piratée, atteindrait encore directement
`http://gatewarden:81` : activez la [double authentification](#double-authentification).

## Sauvegarder et restaurer

La page « Sauvegarde » télécharge un seul fichier chiffré : base, comptes,
identifiants DNS, certificats et leurs clés, comptes ACME et autorité interne.
Votre mot de passe est redemandé, ainsi qu'une **phrase secrète** d'au moins 12
caractères. Gardez-la ailleurs que sur ce serveur : sans elle, le fichier est
irrécupérable. Votre fichier `.env` n'est pas dans la sauvegarde, ni les
[requêtes et statistiques](#ce-qui-est-gardé).

Restaurer remplace **tout**, comptes compris, et redémarre Gatewarden : les sites
sont coupés quelques secondes et tout le monde doit se reconnecter. Le fichier est
vérifié en entier avant ; s'il est refusé, rien ne change. Une sauvegarde d'une
version plus ancienne est migrée ; celle d'une version plus récente est refusée.
Les règles d'accès reviennent aussi à leur état d'alors : un site réservé après la
sauvegarde redevient **public**, et un membre supprimé depuis réapparaît.

- **Machine neuve :** démarrez Gatewarden, puis « Restaurer une sauvegarde » sur
  l'écran d'initialisation, avec le jeton des journaux.
- **Revenir en arrière :** l'état d'avant la dernière restauration reste dans
  `/data/before-restore`, en clair comme le reste de `/data` (voir plus bas).
  Supprimez-le quand vous n'en avez plus besoin.
- **Jetons des connecteurs :** la restauration ramène ceux de la sauvegarde. Si vous avez
  renouvelé un jeton depuis parce qu'il avait fuité, renouvelez-le de nouveau.
- **Mémoire :** une sauvegarde ou une restauration demande 256 Mio pendant une
  seconde environ.
- **Taille :** 64 Mio au plus pour le fichier, 512 Mio une fois ouvert. Au-delà,
  la sauvegarde est refusée dès sa création.

Pour annuler la dernière restauration, remettez l'état précédent en place ; celui
de la restauration est gardé dans `/data/replaced` (supprimez ce dossier s'il existe
déjà) :

```sh
docker compose stop
```

```sh
docker compose run --rm --no-deps --entrypoint sh gatewarden -ec 'cd /data; mkdir replaced; mv gatewarden.db* caddy replaced/; mv before-restore/* .; rmdir before-restore'
```

```sh
docker compose start
```

Le format est celui de [age](https://age-encryption.org) : `age -d fichier.age |
tar -xz` ouvre une sauvegarde sans Gatewarden.

### Sauvegardes automatiques

La page « Sauvegarde » les règle. Chaque nuit à 3 h (l'heure est au choix), Gatewarden fait
une sauvegarde chiffrée, la **relit entièrement**, la copie vers chaque destination activée,
vérifie que la copie est complète, puis seulement efface les anciennes. Rien n'est actif au
départ. La première a lieu dans la minute qui suit l'enregistrement, ou dix minutes après le
démarrage si Gatewarden vient de démarrer.

![Sauvegardes automatiques : dernière réussite, destinations, heure, nombre de copies et phrase secrète](screenshots/backup.fr.webp)

- **Phrase secrète :** enregistrée sur le serveur, en clair dans `/data`, et jamais
  réaffichée. **Notez-la ailleurs**, et contrôlez votre note avec « Vérifier » : sans elle, les
  copies sont illisibles. Si vous la changez, les anciennes copies gardent l'ancienne.
- **Copies gardées :** 7 jours, 4 semaines et 6 mois, soit 17 fichiers au plus. Seuls les
  fichiers de cette installation sont effacés ; le dossier peut contenir autre chose, mais pas
  des dizaines de milliers de fichiers : sa liste ne serait plus lue.
- **Échec :** nouvel essai après 5, 15, puis toutes les 60 minutes, sans gêner les autres
  destinations. Après 30 heures sans réussite, une [alerte](#être-prévenu) part, si vous avez
  réglé un moyen d'envoi. Le tableau de bord montre l'échec aussitôt.
- **Après une restauration**, l'installation prend un nouveau nom : les copies d'avant ne sont
  plus ni listées ni effacées. Ainsi, une machine d'essai restaurée depuis votre sauvegarde ne
  touche jamais aux copies de la vraie. Mais elle fait aussi les siennes : coupez-les-y.

#### Vers une autre machine, par SFTP (comme `scp`)

Toute machine que vous joignez avec `scp` convient presque toujours. Dans Gatewarden, cochez
« SFTP », indiquez le serveur et l'utilisateur, puis « Créer la clé de Gatewarden » : ajoutez la
ligne affichée à `~/.ssh/authorized_keys` de cet utilisateur. « Essayer » montre l'empreinte du
serveur, à comparer avec celle qu'il donne lui-même :

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Si cette empreinte change un jour, plus rien n'est envoyé.

Mieux qu'un compte ordinaire : un compte sans shell, enfermé dans son dossier. Sur le serveur
qui reçoit, en root :

```sh
useradd --system --home-dir /srv/gatewarden --shell /usr/sbin/nologin gatewarden
```

```sh
mkdir -p /srv/gatewarden/copies /etc/ssh/keys && chown gatewarden /srv/gatewarden/copies
```

Collez la ligne de la clé dans `/etc/ssh/keys/gatewarden`, ajoutez ceci à la fin de
`/etc/ssh/sshd_config`, puis rechargez le service SSH. Le dossier à indiquer dans Gatewarden est
alors `copies`.

```
Match User gatewarden
    AuthorizedKeysFile /etc/ssh/keys/%u
    ChrootDirectory /srv/gatewarden
    ForceCommand internal-sftp
    AllowTcpForwarding no
    X11Forwarding no
```

#### Vers un stockage S3

OVH, Scaleway, Backblaze, MinIO… Indiquez l'adresse du service (`https://s3.gra.io.cloud.ovh.net`),
la région (`gra`), le bucket, déjà créé, et une clé réservée à cet usage.

**Une clé qui ne peut pas effacer** protège vos copies d'un intrus maître de Gatewarden :
donnez-lui seulement `s3:ListBucket`, `s3:GetObject` et `s3:PutObject`, activez les **versions**
du bucket (sans elles, réécrire un fichier l'efface), et laissez une règle de l'hébergeur retirer
les vieux fichiers. Gatewarden signale alors que l'effacement est refusé ; c'est voulu.

#### Vers Nextcloud ou un autre WebDAV

L'adresse d'un dossier Nextcloud a la forme
`https://cloud.exemple.fr/remote.php/dav/files/UTILISATEUR/gatewarden`. Créez un mot de passe
d'application (Paramètres, Sécurité) au lieu de donner le vôtre. HTTPS est exigé, avec un
certificat valide. Le dernier dossier est créé s'il manque.

#### Vers un dossier de la machine

Pour un NAS déjà monté ou un second disque, ajoutez cette ligne sous `volumes:` du service
`gatewarden`, puis `docker compose up -d` :

```yaml
      - /mnt/nas/gatewarden:/backups
```

- Un dossier **sur le même disque** ne protège pas de la panne de ce disque.
- Un NAS monté **après** Gatewarden n'est pas vu : redémarrez alors le conteneur. Et si le NAS
  n'est pas monté du tout, les fichiers vont sur le disque local, à la place. Un
  [volume NFS ou CIFS de Docker](https://docs.docker.com/engine/storage/volumes/) évite les deux.
- Les fichiers appartiennent à root. Un partage NFS le refuse souvent (`root_squash`).

#### Tester sa sauvegarde

Une sauvegarde jamais restaurée n'est qu'un espoir. De temps en temps, téléchargez une copie
depuis la page « Sauvegarde », puis restaurez-la sur une machine d'essai ou, sans rien toucher à
la vraie, dans un Gatewarden jetable :

```sh
docker run --rm --name gatewarden-essai -p 127.0.0.1:8181:81 ghcr.io/xavfmp/gatewarden:0.9
```

Ouvrez `http://127.0.0.1:8181`, « Restaurer une sauvegarde », avec le jeton affiché dans le
terminal. `Ctrl+C` efface le tout. Cet essai emploie vos vrais réglages : il peut envoyer des
alertes et, au bout de dix minutes, des sauvegardes. Arrêtez-le avant.

#### Avec `cron`

La commande `gatewarden backup` existe toujours, pour qui préfère ses propres scripts. Elle lit
la phrase secrète sur son entrée et écrit la sauvegarde sur sa sortie :

```
15 3 * * * cd /chemin/gatewarden && umask 077 && docker compose exec -T gatewarden gatewarden backup < phrase.txt > partiel.age && mv partiel.age "gatewarden-$(date +\%F).age"
```

Pour passer à l'automatique, reprenez la même phrase, puis retirez cette ligne de `crontab -e`.

## Mettre à jour

Faites une sauvegarde, puis :

```sh
docker compose pull && docker compose up -d
```

`GATEWARDEN_VERSION` (dans `.env`) choisit la version : `0.9`, par défaut, suit les
corrections de la version 0.9 ; `0.9.0` ne suit rien. Lisez `CHANGELOG.md` avant de
changer le deuxième nombre. Si vous construisez l'image :

```sh
git pull && docker compose up -d --build
```

La base est migrée au démarrage, après copie dans `gatewarden.db.vN.bak`. Une
version plus ancienne refuse de démarrer sur une base plus récente. Pour revenir à
une ancienne version, il faut donc repartir d'un volume `data` vide et y restaurer
la sauvegarde faite avant la mise à jour.

Depuis la version 0.8 : remplacez `0.8` par `0.9` dans le fichier Compose, ou dans
`GATEWARDEN_VERSION`, sinon vous restez en 0.8. Vous vous connectez comme avant tant que vous
n'activez pas la [double authentification](#double-authentification). Un script qui ajoute ou
supprime des administrateurs par l'API doit maintenant envoyer aussi le mot de passe.

Depuis la version 0.7 : la même chose. Aucune [sauvegarde automatique](#sauvegardes-automatiques)
n'a lieu tant que vous ne l'avez pas réglée ; une ligne `cron` existante marche toujours.

Depuis la version 0.6 : la même chose. Aucune [alerte](#être-prévenu) ne part tant que
vous ne l'avez pas réglée.

Depuis la version 0.4 : rien à faire. Aucun port de plus n'est ouvert.

Depuis la version 0.3 : les requêtes de tous vos sites sont désormais
[enregistrées](#ce-qui-est-gardé), adresse des visiteurs comprise. Réglez-le site par site
si vous ne le voulez pas.

Depuis la version 0.1 : rien à faire. La base est migrée ; le pare-feu et CrowdSec
sont désactivés sur vos sites.

Depuis la version 1C : `docker-compose.yml` ne construit plus l'image, il la
télécharge. Vos données sont conservées.

Depuis la version 1B : rien à faire. La base est migrée (copie
`gatewarden.db.v2.bak`) et vos hôtes restent des hôtes proxy. Les streams restent
fermés tant que vous n'ouvrez pas de ports.

Depuis la version 1A : rien à faire. La base est migrée (copie
`gatewarden.db.v1.bak`), les fichiers de données deviennent privés, et vos hôtes
sont conservés. La première construction de l'image est plus longue.

## Limites connues

- Requêtes : le trafic des streams n'est pas enregistré. Un WebSocket n'apparaît qu'à sa
  fermeture. La durée d'une réponse interrompue n'est pas connue. Dans un fuseau décalé d'une demi-heure, les jours des statistiques commencent à
  une demi-heure près.
- Pare-feu : les réponses des sites ne sont pas analysées, ni les messages
  WebSocket. Les 500 derniers événements sont gardés en mémoire et disparaissent au
  redémarrage ; la page « Requêtes » garde les blocages et leurs règles.
- Le chemin demandé est affiché dans la page « Sécurité », sans ses paramètres : un
  jeton placé dans le chemin même (`/lien/abc123`) y est donc visible.
- Derrière un autre proxy ou un CDN, Gatewarden ne voit que l'adresse de celui-ci.
- Streams : pas de TLS terminé par Gatewarden, ni d'adresse du client transmise à
  la cible.
- Connecteurs : UDP seulement ; un réseau qui le bloque ne peut pas en héberger. Un
  certificat ou un annuaire LDAP ne se joint pas à travers un connecteur.
  Quand un client a fini d'envoyer et que la cible reste muette cinq minutes, la connexion
  est fermée ; une connexion simplement inactive ne l'est pas.
- Après un changement de configuration, les WebSocket ouverts sont coupés au
  bout de 24 h ; un redémarrage du conteneur les coupe aussitôt.
- La création du premier compte et la limite des essais de connexion s'appuient
  sur l'adresse du client. Selon le réseau Docker (IPv6 notamment), Gatewarden
  peut voir l'adresse de la passerelle à la place : le jeton reste alors la seule
  protection de l'initialisation.
