# Exceptions à CrowdSec (0.9.7) : conception et plan

**But :** ne plus se faire bannir par un usage normal, et le régler dans l'interface, sans `cscli`
ni fichier posé à la main. Demandé avant la 1.0, après qu'une synchronisation Seafile a fait
bannir son propriétaire (`crowdsecurity/http-crawl-non_statics`, 91 blocs en quelques secondes).

## Conception

1. **Adresses jamais bannies**, pour tous les sites : adresse ou plage, IPv4 ou IPv6, et un
   commentaire. Caddy ne les fait pas contrôler par CrowdSec, liste communautaire comprise, et
   n'écrit pas leurs requêtes dans le journal que lit CrowdSec. Le pare-feu et le portail
   s'appliquent toujours.
2. **Chemins ignorés par CrowdSec**, par site, avec la syntaxe et les règles de « Chemins sans
   pare-feu ». Leurs requêtes, réussies ou non, ne sont pas écrites dans le journal que lit
   CrowdSec. Une adresse déjà bannie y reste refusée.

Dans les deux cas, les requêtes restent dans « Requêtes » et les statistiques.

### Voies examinées

| Voie | Pour | Contre |
|---|---|---|
| **Dans Caddy, en choisissant le journal requête par requête (retenue)** | effet immédiat, dans les sauvegardes, clé de lecture seule inchangée | CrowdSec ne sait rien des exceptions |
| Listes blanches de CrowdSec | son mécanisme prévu | exige un droit d'écriture sur CrowdSec ; hors des sauvegardes |
| Ne garder que les requêtes en erreur | plus strict | une application qui répond souvent 404 ferait encore bannir ; module Caddy à écrire |

### Moyens

- La variable `access_logger_names` de Caddy remplace, pour une requête, les journaux de son site :
  il ne reste que `requests`. Si le site n'a pas d'autre journal, `log_skip` suffit.
- Bornes : 100 adresses ; plage d'au moins `/8` en IPv4 et `/16` en IPv6 ; commentaire de
  100 caractères. Une plage est ramenée à son réseau (`192.168.1.7/24` → `192.168.1.0/24`).
- La redirection HTTP → HTTPS d'un chemin ignoré l'est aussi.

## Contraintes

Documenter, code compris, en français ; textes de l'interface en français et en anglais ; aucune
nouvelle dépendance ; pas de publication sans accord.

## À surveiller

- Une adresse ambiguë (`/seafhttp/../login`) ne doit pas profiter de l'exception.
- Un site sans journal des requêtes ne doit pas en gagner un, ni un avertissement par requête.
- Une adresse IPv4 écrite en IPv6 (`::ffff:192.0.2.1`) désigne l'adresse IPv4.
- Une base d'avant la 0.9.7 s'ouvre sans exception.
- L'adresse à autoriser peut être déjà bannie : le déblocage n'attend pas la fin du bannissement.

## Étapes

- [x] **1. Chemins par site.** `host.Security.CrowdSecPaths []string` (`crowdsecPaths`), colonne
  `hosts.crowdsec_paths`, `caddycfg.unwatched(h, o) []any` après `logHead`.
  Test : `TestCrowdSecPaths`, avec un vrai Caddy, lit les deux journaux.
- [x] **2. Adresses.** `host.AllowedAddress{ID, Address, Note}`, table `crowdsec_allowed`,
  `Snapshot.Allowed`, `caddycfg.Options.Allowed []string`, `GET/POST /api/security/allowed`,
  `DELETE /api/security/allowed/{id}`, `allowed` sur chaque bannissement.
  Tests : validation, aller-retour en base, API, et `TestCrowdSecAllowed` avec un vrai Caddy et
  un faux CrowdSec qui bannit 127.0.0.1.
- [x] **3. Interface.** Champ dans `SecurityTab`, composant `AllowedAddresses`, bouton
  « Toujours autoriser » sur un bannissement.
- [ ] **4. Bout en bout.** Avec un vrai CrowdSec : il ne lit pas les requêtes sous un chemin ignoré
  (`test/crowdsec/check.sh`) ; une adresse autorisée passe malgré son bannissement
  (`TestCrowdSecBanned`). Le bannissement par une vraie aspiration ne s'essaie pas sur le banc :
  CrowdSec ignore les adresses privées.
- [x] **5. Guide, CHANGELOG, essai de mise à jour, relecture.**
