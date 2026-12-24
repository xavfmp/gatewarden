# Versions

Gatewarden suit la forme `X.Y.Z`. Tant que `X` vaut 0, une version `0.Y.0` peut
demander une action, décrite ici ; une version `0.Y.Z` ne fait que corriger.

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
