# Résultats de la phase 0

## Verdict : continuer avec Caddy

Aucun point ne remet en cause l'approche. Trois écarts au design sont à trancher avant
la phase 1 (CrowdSec « bloquer si indisponible », coupure des WebSocket, le coût du
WAF sur les corps de requête étant depuis traité : voir la dernière section).

| Promesse du design | Verdict | Preuve |
|---|---|---|
| Une build unique avec tous les modules | oui, avec contournement | `check-image.sh` |
| x86_64 et ARM64 | compile ; ARM64 non exécuté | `docker buildx build` |
| HTTP/3, ML-KEM, TLS 1.2 minimum | oui | `tls_test.go` |
| ACME HTTP-01 | oui | `TestACMEHTTP01` |
| DNS-01 | non testé (module présent) | `check-image.sh` |
| OCSP stapling | oui (autorités avec OCSP) | `TestOCSPStapling` |
| WAF compatible ModSecurity | oui, avec réglages | `waf_test.go` |
| Le WAF tient la charge | oui à 200 req/s en GET ; gros corps accélérés et bornés | `load_test.go`, `waf_limit_test.go` |
| CrowdSec | oui | `crowdsec_test.go` |
| Bloquer si CrowdSec indisponible | **non** | voir tâche 5 |
| Rechargement sans coupure | partiel : WebSocket coupées | `reload_test.go` |
| Streams TCP | oui ; UDP non testé | `TestLayer4TCP` |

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
- Mode « live » : la requête passe aussi (`TestCrowdSecDownLiveModeFailsOpen`).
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

## Charge (tâche 7)

Machine : 8 processeurs virtuels QEMU, client et serveur sur la même machine. 200 requêtes
GET par seconde pendant 30 s, deux exécutions.

| | p50 | p99 | erreurs |
|---|---|---|---|
| sans WAF | 0,37 à 0,44 ms | 0,82 à 0,99 ms | 0 |
| avec WAF | 1,3 à 1,5 ms | 2,5 à 2,9 ms | 0 |

Mémoire de Caddy observée : environ 80 Mio au maximum ; processeur jusqu'à 40 % d'un cœur
(relevé `docker stats` toutes les quelques secondes).

**Risque de déni de service sur les corps de requête.** Temps de réponse mesuré avec le WAF
pour un corps JSON ou de formulaire accepté : environ 0,6 s pour 116 Kio, **5,3 à 5,8 s pour
1 Mio**, soit une croissance à peu près linéaire. Avec la limite à 100 Mio posée dans le banc,
**une seule** requête pourrait occuper un cœur pendant plusieurs minutes (extrapolation, non
mesurée). `tx.early_blocking` n'y change rien, ces types étant autorisés, et
`SecRequestBodyNoFilesLimit` **n'est pas appliqué par Coraza 3.8.2**.

À prévoir en phase 1, et à valider par un test : une limite de taille par type de contenu ou
par chemin devant le WAF (handler `request_body` de Caddy, ou règle sur `Content-Length`,
qui ne couvre pas les corps sans longueur annoncée), et une limite de débit.

Le débit maximal n'a pas été cherché.

## Points relevés à la relecture, non traités

- L'API d'administration écoute sur `0.0.0.0:2019` dans le réseau du banc : `origins` n'est pas
  un contrôle d'accès. En phase 1, utiliser une socket Unix ou la boucle locale.
- Non testés : rechargement pendant une réponse en HTTP/3, flux `text/html` ou `text/plain`
  à travers le WAF (risque de mise en tampon), configuration refusée au démarrage (port occupé).
- Le banc : Ctrl+C peut le laisser tourner ; `go mod tidy` à chaque passe demande le réseau ;
  `measure` ne vérifie pas le débit réellement atteint.

## Comparaison de WAF plus légers

`sh phase0/wafcompare/run.sh`. Même machine, médiane de 3 requêtes.

| | CRS + Coraza | CRS + coraza-wasilibs 0.3.0 | CrowdSec AppSec (vpatch + generic) |
|---|---|---|---|
| Attaques d'essai bloquées | 12/12 | 12/12 | 2/12 (`.env`, `.git`) |
| Faux positifs | 2/9 | 2/9 | 0/9 |
| JSON 116 Kio | 609 ms | 42 ms | 3 ms |
| JSON 1 Mio | 5,3 s | 0,38 s | 10 ms |
| Formulaire 1 Mio | 5,8 s | 0,39 s | 10 ms |

- Les 2 faux positifs de CRS sont `PUT` et `DELETE`, refusés par sa politique de méthodes par
  défaut : à autoriser par réglage pour les API.
- AppSec avec ces collections vise des failles connues (CVE), pas les attaques génériques. La
  liste d'essai est générique : elle ne mesure pas sa couverture des CVE. AppSec avec CRS n'a
  pas été essayé.
- coraza-wasilibs : environ 15 fois plus rapide à détection identique sur ces essais. Tous les
  tests `TestWAF*` passent. Mémoire de Caddy observée pendant ces tests : jusqu'à environ
  190 Mio, contre environ 80 Mio sans. ARM64 compile, non exécuté.
- Une limite de taille reste nécessaire : à 0,4 s par Mio, un corps de 100 Mio coûterait
  encore de l'ordre de 40 s (extrapolation).

**Recommandation :** OWASP CRS avec coraza-wasilibs, plus une limite de taille par défaut.
AppSec peut s'ajouter plus tard comme protection rapide contre les CVE.

## Décision : CRS avec coraza-wasilibs et limite de taille (adoptée)

- L'image principale embarque désormais coraza-wasilibs (`caddy/wasi/`).
- Hors fichiers, un corps de plus de 1 Mio est refusé (413) en quelques dizaines de ms, pour
  JSON, formulaire, champ multipart, XML, avec ou sans longueur annoncée
  (`waf_limit_test.go`). Les règles doivent précéder CRS, sinon le refus arrive après
  l'analyse complète.
- Les fichiers envoyés en multipart ne sont pas concernés (limite totale : 100 Mio).
- Coût restant, au pire : environ 0,4 s par requête de 1 Mio. La limite de débit reste à
  prévoir. Le débit avec WAF au-delà de 200 req/s n'a pas été mesuré.
- Dans le produit, le WAF s'active site par site.

Les mesures des sections précédentes sans coraza-wasilibs (5 s par Mio) sont conservées pour
mémoire et ne décrivent plus l'image actuelle.

## Débit maximal (Caddy limité à 2 cœurs)

`sh phase0/throughput/run.sh`. HTTPS en HTTP/2, 64 requêtes en parallèle pendant 20 s,
trois exécutions, sans erreur. Client, service d'exemple et Caddy sur la même machine
(8 processeurs virtuels QEMU).

| Requête | WAF | req/s | p50 | p99 |
|---|---|---|---|---|
| GET avec paramètres | non | 17 000 à 18 500 | 3,3 ms | 9 ms |
| GET avec paramètres | oui | environ 2 000 | 31 ms | 57 ms |
| POST JSON 2 Kio | non | environ 14 800 | 4 ms | 11 ms |
| POST JSON 2 Kio | oui | environ 1 140 | 54 ms | 104 ms |

- Le WAF divise le débit par 9 (GET) à 13 (JSON) : environ **1 000 GET/s ou 570 POST JSON/s par
  cœur** sur cette machine. Ses latences ci-dessus sont celles d'un proxy saturé.
- Sans WAF, Caddy n'atteignait que 180 à 190 % de ses 200 % : ces débits sont des minimums.
- Mémoire : environ 190 Mio avec le WAF chargé, jusqu'à 330 Mio sous charge JSON.
- **Réglage à poser par Gatewarden :** `max_idle_conns_per_host` (32 par défaut). Avec 64
  requêtes en parallèle, le réglage par défaut épuisait les ports vers le service et donnait
  des erreurs 502, même sans WAF.

## Mémoire du WAF avec plusieurs réglages (phase 2)

Les mesures précédentes ne portaient que sur un site. Coraza garde une instance par jeu de
réglages distinct, et la recherche de motifs (`@pm`) de coraza-wasilibs 0.3.0 ne rend jamais sa
mémoire (`go-aho-corasick`, sous wazero) :

| Caddy, WAF chargé | Tous les opérateurs WASM | Sans `@pm` en WASM |
|---|---|---|
| 20 sites aux réglages différents | 1,2 Gio | 128 Mio |
| Un réglage changé 40 fois | 124 Mio → 2,4 Gio | 102 → 111 Mio |

`caddy/wasi` n'enregistre donc plus que les expressions régulières et la détection de XSS.
Suite de tests et débit repassés ensuite, sur la même machine : 1 936 GET/s et 1 146 POST JSON/s
avec WAF (20 731 et 16 371 sans), 0,37 s pour 1 Mio de JSON. `TestWAFMemory` (`internal/engine`)
surveille la mémoire.

## Contrôle d'accès du portail (phase 3)

`TestAccessThroughput` (`internal/caddycfg`, avec `BENCH=1`) : vrai Caddy, vrai portail, vraie
base, 32 requêtes en parallèle pendant 5 s, deux exécutions, sans TLS, tout sur la même machine.

| Site | req/s | p50 | p99 |
|---|---|---|---|
| public | 50 400 à 51 100 | 0,47 ms | 2,8 ms |
| réservé, base relue à chaque requête | 3 800 | 7,7 ms | 23 ms |
| réservé, sessions gardées en mémoire (retenu) | 26 100 à 26 300 | 0,97 ms | 4,4 ms |

Un changement fait par Gatewarden efface cette mémoire aussitôt ; elle ne dure de toute façon
qu'une seconde (`internal/portal/view.go`).

## Journal des requêtes (phase 4)

Même machine, client, Caddy, cible et Gatewarden ensemble ; cible vide, 32 connexions,
base sur disque local. Reproduire : `BENCH=1`, `go test -run TestLogThroughput
./internal/caddycfg` dans l'image de test.

| Niveau du site | Requêtes/s | p50 | p99 | Débit gardé |
|---|---|---|---|---|
| `off` | 50 600 | 0,48 ms | 2,6 ms | 100 % |
| `stats` | 40 600 | 0,61 ms | 3,1 ms | 80 % |
| `full` | 37 600 | 0,67 ms | 3,3 ms | 74 % |

Objectif (`full` ≥ 60 % de `off`) atteint, sans une requête perdue. C'est le pire cas :
la cible répond aussitôt, et tout se partage les mêmes processeurs. Non mesuré :
disque lent, ARM64.

## Site joint par un connecteur (phase 5)

`TestRemoteThroughput` (`internal/caddycfg`, avec `BENCH=1`) : vrai Caddy, vrai tunnel WireGuard,
client, Gatewarden, connecteur et cible sur la même machine ; cible vide, 32 connexions, 5 s,
deux exécutions.

| Site | Requêtes/s | p50 | p99 | Débit gardé |
|---|---|---|---|---|
| direct | 55 000 à 55 100 | 0,45 ms | 2,5 ms | 100 % |
| par un connecteur | 23 500 à 23 700 | 1,23 ms | 3,7 ms | 43 % |

Objectif (≥ 35 % du direct) atteint. C'est le pire cas : le chiffrement des deux bouts se partage
les mêmes processeurs, et la cible répond aussitôt. Non mesuré : une vraie ligne Internet, ARM64.
