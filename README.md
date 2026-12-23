# Gatewarden

Gestionnaire de reverse proxy avec interface web, sur une base Caddy.

**Statut : prototype (phase 0) terminé.** Rien n'est utilisable en production.
Résultats : `phase0/RESULTS.md`.

- Design : `docs/superpowers/specs/2026-12-23-gatewarden-design.md`
- Plan de la phase 0 : `docs/superpowers/plans/2026-12-23-gatewarden-phase0.md`

## Construire et tester (Docker requis)

```sh
docker build -t gatewarden-caddy:phase0 phase0   # image Caddy avec ses modules
sh phase0/check-image.sh                         # modules et version attendus
sh phase0/run.sh                                 # banc de test complet
sh phase0/run.sh WAF                             # seulement les tests dont le nom correspond
sh phase0/wafcompare/run.sh                      # comparaison des WAF
sh phase0/throughput/run.sh                      # débit maximal avec et sans WAF
```

## Licence

AGPL-3.0, voir `LICENSE`.
