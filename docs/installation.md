# Installer Gatewarden

Version en cours de développement : à réserver aux essais.

## Prérequis

- Docker avec `docker compose` ; x86_64 ou ARM64.
- Ports libres : 80/TCP, 443/TCP, 443/UDP (HTTP/3) et 81/TCP.
- Pour les certificats Let’s Encrypt : un nom de domaine qui pointe vers la
  machine, avec le port 80 ou 443 joignable depuis Internet.

## Démarrer

```sh
docker compose up -d --build
```

Au premier démarrage, un jeton d'initialisation s'affiche dans les journaux :

```sh
docker compose logs gatewarden
```

Ouvrez http://127.0.0.1:81, saisissez le jeton, puis créez le compte
administrateur (mot de passe de 12 caractères au moins). Il n'y a aucun mot de
passe par défaut. Un nouveau jeton est tiré à chaque démarrage tant qu'aucun
compte n'existe.

## Plusieurs administrateurs

La page « Utilisateurs » permet d'en ajouter et d'en retirer. Tous ont les mêmes
droits ; personne ne peut supprimer son propre compte.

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

## Certificats

La page « Certificats » donne l'état et l'échéance de chaque nom. « Échec
d'obtention » affiche la raison donnée par Caddy, qui réessaie de lui-même ; les
causes habituelles sont un nom qui ne pointe pas vers la machine ou les ports 80
et 443 fermés. Après un redémarrage, un échec n'apparaît qu'au nouvel essai.

## Réglages

| Variable | Rôle |
|----------|------|
| `GATEWARDEN_ACME_EMAIL` | Adresse de contact donnée à Let’s Encrypt |
| `GATEWARDEN_ADMIN_BIND` | Adresse de la machine où publier le port 81 (défaut `127.0.0.1`) |
| `GATEWARDEN_ADMIN_ALLOW_PROXY` | `true` pour accéder à l’interface à travers un reverse proxy (refusé par défaut) |
| `GATEWARDEN_ACME_CA` | Autre serveur ACME (HTTPS), par exemple celui d'essai de Let’s Encrypt : `https://acme-staging-v02.api.letsencrypt.org/directory` |
| `GATEWARDEN_ACME_CA_ROOT` | Certificat racine de ce serveur, s'il est privé |

## Exposer l'interface au réseau local

L'interface est en **HTTP, sans chiffrement**. Par défaut elle n'est joignable
que depuis la machine. Pour le réseau local :

```sh
GATEWARDEN_ADMIN_BIND=192.168.1.10 docker compose up -d
```

Mettez l'adresse de la machine sur ce réseau, jamais `0.0.0.0` sur une machine
exposée à Internet, et ne redirigez pas le port 81 sur votre routeur. Le mot de
passe et la session circulent en clair sur ce réseau. Pour un accès distant,
passez par un tunnel SSH ou un VPN.

Gatewarden refuse par défaut les requêtes relayées par un proxy (en-têtes
`X-Forwarded-For`, `Via`…) : un hôte qui viserait le port 81 ne publie donc pas
l'interface. Si vous la placez volontairement derrière un proxy HTTPS, définissez
`GATEWARDEN_ADMIN_ALLOW_PROXY=true` ; la limite des essais de connexion est alors
commune à tous les visiteurs de ce proxy.

## Sauvegarder et restaurer

Tout est dans le volume `data` (`/data`) : base, comptes, certificats et leurs
clés. Arrêtez avant de copier, et protégez l'archive (elle contient des clés).

```sh
docker compose stop
```

```sh
docker compose run --rm --no-deps -v "$PWD":/sauvegarde --entrypoint sh gatewarden -c 'umask 077; tar -czf /sauvegarde/gatewarden-data.tgz -C /data .'
```

```sh
docker compose start
```

L'archive appartient à `root` et n'est lisible que par lui. Pour restaurer,
remplacez `-czf` par `-xzf` sur un volume vide.

## Mettre à jour

```sh
git pull && docker compose up -d --build
```

La base est migrée au démarrage, après copie dans `gatewarden.db.vN.bak`. Une
version plus ancienne refuse de démarrer sur une base plus récente.

## Limites connues

- Pas encore dans l'interface : WAF, CrowdSec, authentification des sites,
  redirections, streams, certificats importés, DNS-01 (donc pas de certificat
  Let’s Encrypt pour `*.`), gestion des utilisateurs, statistiques.
- Après un changement de configuration, les WebSocket ouverts sont coupés au
  bout de 24 h ; un redémarrage du conteneur les coupe aussitôt.
- La création du premier compte et la limite des essais de connexion s'appuient
  sur l'adresse du client. Selon le réseau Docker (IPv6 notamment), Gatewarden
  peut voir l'adresse de la passerelle à la place : le jeton reste alors la seule
  protection de l'initialisation.
- Les images ARM64 sont compilées mais n'ont pas encore été exécutées.
