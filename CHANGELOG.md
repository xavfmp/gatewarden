# Versions

Gatewarden suit la forme `X.Y.Z`. Tant que `X` vaut 0, une version `0.Y.0` peut
demander une action, décrite ici ; une version `0.Y.Z` ne fait que corriger.

## 0.1.0 (2026-12-24)

Première version publiée.

- Hôtes proxy, redirections, domaines en 404, streams TCP et UDP.
- HTTP/1.1, HTTP/2 et HTTP/3 ; certificats Let's Encrypt (HTTP ou DNS chez 22
  fournisseurs), internes ou importés.
- Sauvegarde chiffrée et restauration, depuis l'interface ou en ligne de commande.
- Plusieurs administrateurs, journal des changements, interface en français et en
  anglais.
