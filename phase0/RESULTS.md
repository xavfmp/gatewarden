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

## WAF Coraza + OWASP CRS 4.31 (tâche 4)

Validé : blocage d'une injection SQL, pas de faux positif sur les requêtes d'essai,
WebSocket, flux SSE non mis en tampon, envoi multipart de 20 Mio.

Réglages indispensables, que Gatewarden devra poser lui-même :

- `SecRuleEngine On` (les réglages recommandés ne font que détecter) ;
- `SecRequestBodyLimit` (par défaut, tout corps de plus de 12,5 Mio est rejeté en 413) ;
- `tx.early_blocking=1`. Sans lui, un corps `application/octet-stream` de 1 Mio coûte
  environ 10 s de processeur avant d'être refusé : **risque de déni de service**.

Limite à traiter dans le produit : CRS refuse par défaut `application/octet-stream`.
Les services qui envoient du binaire brut (WebDAV, Nextcloud, registres d'images…)
auront besoin d'exceptions par site ou par chemin.

## CrowdSec, bouncer 0.15.2 (tâche 5)

Validé : requête autorisée, adresse bannie refusée (403), trafic maintenu quand CrowdSec
est arrêté.

**Écart au design : « bloquer si indisponible » n'est pas possible avec ce module.**

- Mode « streaming » (défaut) : les décisions sont en mémoire. D'après le code, les
  bannissements connus restent appliqués pendant une panne ; après un redémarrage de
  Caddy, tout passe jusqu'au premier chargement réussi.
- Mode « live » : l'erreur de l'API est journalisée puis la requête passe (testé).
- `enable_hard_fails` : d'après le code, arrête Caddy en entier (non testé).

Pour tenir le design : faire évoluer le bouncer (contribution amont ou fork), ou
retirer l'option. La panne doit dans tous les cas être détectée par Gatewarden
lui-même pour afficher l'avertissement prévu.

## Rechargement à chaud et streams (tâche 6)

Validé : une réponse en cours se termine, une configuration invalide est refusée sans
effet, relais TCP avec caddy-l4.

**Écart à l'anti-objectif « un changement ne coupe pas les connexions » :** au
rechargement, les WebSocket sont coupées immédiatement par défaut, et à l'expiration de
`stream_close_delay` s'il est posé (mesuré : 30 s pour 30s). Elles ne sont jamais
conservées indéfiniment. Gatewarden devra poser un délai long et le dire à
l'utilisateur, ou regrouper les changements. Non testé : le sort des flux TCP
layer4 pendant un rechargement.
