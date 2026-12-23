# Gatewarden

Gestionnaire de reverse proxy avec interface web, sur une base Caddy.

**Statut : prototype (phase 0).** Rien n'est utilisable en production.

- Design : `docs/superpowers/specs/2026-12-23-gatewarden-design.md`
- Plan de la phase 0 : `docs/superpowers/plans/2026-12-23-gatewarden-phase0.md`

## Construire et tester (Docker requis)

```sh
docker build -t gatewarden-caddy:phase0 phase0   # image Caddy avec ses modules
sh phase0/check-image.sh                         # modules et version attendus
sh phase0/run.sh                                 # banc de test complet
```

## Licence

AGPL-3.0, voir `LICENSE`.
