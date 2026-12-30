<img src="web/public/favicon.svg" alt="" width="72">

# Gatewarden

**Français** · [English](README.en.md)

Gestionnaire de reverse proxy avec interface web, sur une base Caddy.

**Statut : version 0.9, jeune.** À réserver aux essais pour l'instant.

![Tableau de bord de Gatewarden : requêtes des dernières 24 heures, erreurs et sites les plus demandés](docs/screenshots/dashboard.fr.webp)

Ce qui marche aujourd'hui :

- hôtes proxy, redirections, domaines en 404, streams TCP et UDP ;
- HTTP/1.1, HTTP/2 et HTTP/3 ;
- certificats Let’s Encrypt, validés par HTTP ou par DNS chez 22 fournisseurs (OVH,
  Gandi, Cloudflare…), certificats internes ou importés ;
- pare-feu applicatif (WAF, règles OWASP CRS) et CrowdSec, au choix pour chaque site ;
- sites réservés à vos membres : passkeys ou mots de passe, groupes, une seule connexion
  pour tous les domaines ; annuaire LDAP facultatif ;
- services d'autres machines, sans y ouvrir de port : un petit conteneur, le connecteur, y
  appelle Gatewarden par un tunnel WireGuard ;
- recherche dans les requêtes reçues, suivi en direct, statistiques par site et pays
  des visiteurs, trouvé sans envoyer leur adresse ailleurs ;
- alertes par e-mail, sur téléphone (ntfy) ou par webhook : site qui ne répond plus,
  connecteur muet, certificat en échec, erreurs, vague de blocages, disque plein ;
- mesures pour Prometheus et état résumé en JSON, en lecture seule, pour vos outils de
  supervision ;
- sauvegarde chiffrée et restauration ; chaque nuit, copie automatique vers une autre machine
  (SFTP), S3, Nextcloud ou un NAS ;
- plusieurs administrateurs, double authentification et journal des changements ;
- tableau de bord : trafic comparé à la veille, sites les plus demandés, et ce qui demande
  une action ;
- interface en français et en anglais, pensée pour un ordinateur ; les pages de connexion
  de vos membres vont aussi sur téléphone.

- [Installer](docs/installation.md) (Docker requis)
- [Développer](docs/developpement.md)
- [Versions](CHANGELOG.md)
- [Signaler une faille](SECURITY.md)
- [Design](docs/superpowers/specs/2026-12-23-gatewarden-design.md)
- [Résultats du prototype](phase0/RESULTS.md)

## Licence

AGPL-3.0, voir `LICENSE`. L'image contient les licences de tous ses composants dans
`/usr/share/licenses/gatewarden`. Pays des adresses : [IP Geolocation by DB-IP](https://db-ip.com). Si vous proposez une version modifiée, indiquez
l'adresse de son code avec l'argument de construction `SOURCE_URL` : l'interface
l'affiche.
