# Gatewarden

Gestionnaire de reverse proxy avec interface web, sur une base Caddy.

**Statut : en développement (phase 1D).** Hôtes proxy, redirections, domaines en
404 et streams TCP/UDP ; certificats Let’s Encrypt (validation par HTTP ou par DNS
chez 22 fournisseurs, dont OVH et Gandi), internes ou importés, avec leur état ;
HTTP/1.1, 2 et 3 ; sauvegarde chiffrée et restauration ; plusieurs administrateurs ; journal des changements ; interface
en français et en anglais. À réserver aux essais.

- [Installer](docs/installation.md) (Docker requis)
- [Développer](docs/developpement.md)
- [Versions](CHANGELOG.md)
- [Signaler une faille](SECURITY.md)
- Design : `docs/superpowers/specs/2026-12-23-gatewarden-design.md`
- Résultats du prototype : `phase0/RESULTS.md`

## Licence

AGPL-3.0, voir `LICENSE`. L'image contient les licences de tous ses composants dans
`/usr/share/licenses/gatewarden`. Si vous proposez une version modifiée, indiquez
l'adresse de son code avec l'argument de construction `SOURCE_URL` : l'interface
l'affiche.
