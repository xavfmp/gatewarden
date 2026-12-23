# Résultats de la phase 0

## Image Caddy

- x86_64 et ARM64 compilent (compilation croisée, sans émulation). L'image ARM64 n'a pas été exécutée.
- Caddy 2.11.9 avec les modules attendus (`check-image.sh`).

### Écart : Coraza et CrowdSec ne compilent pas ensemble tels quels

Coraza 3.8.2 demande `github.com/kaptinlin/jsonschema` 0.4.6 ; le bouncer CrowdSec tire
`crowdsec` 1.8.1, qui impose 0.7.7, où une méthode utilisée par Coraza n'existe plus.
Contournement : compiler sans l'opérateur `@validateSchema` (étiquette
`coraza.disabled_operators.validateSchema`), qu'OWASP CRS n'utilise pas.

Conséquences : pas de validation de schéma JSON/XML dans le WAF ; à chaque montée de
version de Coraza ou du bouncer, ce type de conflit peut revenir.

## Licences

Liste complète : `licences.csv` (go-licenses 1.6.0). Apache-2.0, MIT, BSD-2/3, ISC et
une CC0-1.0 (`zeebo/blake3`) : rien d'incompatible avec l'AGPL-3.0. L'outil ne relève
qu'une licence principale par bibliothèque.

## Protocoles, certificats (tâches 2 et 3)

- HTTP/2, HTTP/3, ML-KEM (X25519MLKEM768, en HTTP/2 et 3), refus de TLS 1.1 : validés.
- ACME HTTP-01 contre Pebble : validé. DNS-01 : seule la présence du module Cloudflare
  est vérifiée (pas d'identifiants).
- OCSP stapling d'un certificat chargé depuis un fichier : validé avec une autorité locale.
