# Gatewarden — design

Date : 2026-12-23 · Statut : validé, ajusté après la phase 0 (voir `phase0/RESULTS.md`)

## Intention

Un gestionnaire de reverse proxy avec interface web, dans l'esprit de Nginx Proxy Manager (NPM) : on déclare un domaine, une cible, un certificat, et ça marche, sans éditer de fichier. Gatewarden ajoute ce qui manque à NPM et que NPMplus n'apporte qu'en partie : sécurité moderne intégrée (WAF, CrowdSec, TLS post-quantique), portail d'authentification avec LDAP, logs consultables, statistiques et, à terme, tunnels WireGuard.

**Pourquoi :** pouvoir exposer des services sur Internet depuis un homelab avec un seul outil, simple à piloter, sans assembler à la main nginx, ModSecurity, CrowdSec et Authelia.

## Objectifs

- Une interface web claire, avec la même simplicité d'usage que NPM (voir « Interface »).
- Proxy HTTP/1.1, HTTP/2 et HTTP/3 (QUIC), WebSocket, redirections, hôtes 404, streams TCP/UDP.
- Certificats : Let's Encrypt (HTTP-01, DNS-01 avec wildcard), certificats personnalisés, renouvellement automatique, vue d'ensemble des expirations.
- TLS moderne : TLS 1.2/1.3, échange de clés hybride ML-KEM (X25519MLKEM768), OCSP stapling (pour les autorités qui publient encore OCSP : Let's Encrypt l'a arrêté en 2025).
- WAF (règles compatibles ModSecurity / OWASP CRS) et CrowdSec, activables par site.
- Portail d'authentification type Authelia : connexion unique, utilisateurs gérés dans Gatewarden, passkeys, LDAP facultatif, règles d'accès par domaine et par groupe.
- Recherche et consultation des logs d'accès ; tableau de bord de statistiques.
- Tunnels WireGuard, en dernière phase.
- Chaque phase livre quelque chose d'utilisable seul.

## Hors objectifs

- Être un clone ou une migration automatique de la base NPM (un import peut venir plus tard, ce n'est pas un objectif).
- Remplacer un fournisseur d'identité complet (pas de gestion d'utilisateurs avancée ni de SSO fédéré en phase 1 à 3 au-delà d'un annuaire local, des passkeys et de LDAP).
- Répartition de charge avancée, service mesh, orchestration Kubernetes.
- Gestion multi-nœuds ou haute disponibilité (un seul nœud au départ).

## Anti-objectifs (ce qui serait un échec même si ça fonctionne)

- Une interface qui demande de connaître la syntaxe du moteur pour les cas courants.
- Une mise à jour ou un changement de réglage qui coupe les connexions en cours. Limite connue : après un changement de configuration, les WebSocket sont coupées au bout de 24 h ; l'interface le dit. (Un redémarrage du conteneur, lui, les coupe aussitôt.)
- Une configuration qui ne se reconstruit pas depuis la base : la source de vérité est la base de Gatewarden, jamais un fichier édité à la main.
- Un WAF ou un portail d'authentification qui, en cas de panne, laisse passer le trafic sans le dire (voir « Comportement en cas de panne »).

## Contraintes

- Doit tourner avec Docker : image publiée et fichier `docker-compose.yml` fourni, un conteneur (ou deux) suffit, sur x86_64 et ARM64. Toute phase, prototype compris, se lance avec Docker.
- Toujours documenter, y compris dans le code (commentaires et documentation des paquets, types et fonctions) ; la documentation utilisateur et développeur suit chaque changement.
- Licence AGPL-3.0 (choix de l'auteur). Les licences de Caddy, de ses modules et des bibliothèques embarquées doivent être vérifiées compatibles en phase 0.
- L'interface d'administration ne doit jamais être exposée par défaut hors du réseau local.

## Approches envisagées

1. **Cœur Caddy, piloté par son API, avec un backend Go (retenue).** Caddy fournit HTTP/3, certificats automatiques, OCSP stapling, ML-KEM via Go, et sa config se change à chaud par API. Coraza donne un WAF compatible ModSecurity ; un bouncer CrowdSec existe ; `forward_auth` permet un portail. Contre : nécessite une compilation de Caddy avec des modules, et la communauté de modules est plus petite que celle de nginx.
2. **Rester sur nginx comme NPMplus.** Écosystème et performances connus, familier aux utilisateurs de NPM. Contre : ModSecurity, ML-KEM (OpenSSL 3.5+), HTTP/3 et CrowdSec obligent à compiler et maintenir sa propre build ; chaque changement passe par un rechargement ; c'est exactement la dette que ce projet veut éviter.
3. **Traefik ou Pingora.** Traefik : très bon pour Docker, mais la gestion dynamique par API et les certificats avancés sont moins directs, et l'interface d'admin intégrée ne convient pas. Pingora : performant, mais c'est une bibliothèque Rust, pas un produit : tout serait à écrire.

Choix : approche 1. C'est ma proposition, présentée avec le design et acceptée par l'auteur ; il reste à la valider par un prototype (voir « Phase 0 »).

## Architecture

```
Navigateur ──► Interface web (SPA) ──► API Gatewarden (Go)
                                          │  base SQLite = source de vérité
                                          ▼
                              génère la config JSON, l'envoie via l'API admin
                                          ▼
Internet ──► Caddy (+ Coraza, bouncer CrowdSec, portail auth) ──► services
                          │ logs JSON
                          ▼
                   ingestion ► SQLite (logs, stats)
```

Choix techniques (mes choix, que l'auteur n'a pas tranchés) :
- **Backend :** Go, un seul binaire, qui lance et supervise Caddy.
- **Connexions vers les services :** Gatewarden garde plus de connexions ouvertes que le défaut de Caddy (32), pour éviter des erreurs 502 sous charge.
- **Base :** SQLite, avec sauvegarde simple (un fichier). PostgreSQL n'est pas prévu.
- **Interface :** application web monopage en TypeScript, servie par le backend. Framework au choix du builder, à condition de produire une interface rapide et sobre, sans dépendre d'un service externe.
- **Config :** à chaque modification, le backend régénère la config complète depuis la base et la charge dans Caddy ; en cas d'erreur, l'ancienne config reste active et l'erreur est affichée à l'utilisateur.
- **Portail d'authentification :** composant intégré à Gatewarden (pas Authelia lui-même), pour garder une seule interface et une seule base. Protocoles : cookie de session pour `forward_auth`, OIDC en phase ultérieure. L'annuaire local suffit : LDAP n'est jamais nécessaire (demande de l'auteur, 2026-12-24).

## Interface (« à la mode NPM »)

L'esprit : un tableau de bord simple, des listes avec un bouton « Ajouter », des formulaires à onglets. Un utilisateur de NPM doit s'y retrouver sans lire de documentation.

Écrans :
- **Tableau de bord :** nombre d'hôtes, certificats proches de l'expiration, état de Caddy / CrowdSec / WAF, requêtes et blocages des dernières 24 h.
- **Hôtes proxy :** liste (domaine, cible, certificat, protection, état) avec recherche ; fiche en onglets *Détails* (domaines, schéma, cible, port, WebSocket), *SSL* (certificat, HTTP/3, HSTS), *Sécurité* (WAF, CrowdSec, authentification, listes d'accès), *Avancé* (réservé aux cas rares).
- **WAF, au choix pour chaque site** (onglet *Sécurité*) : un interrupteur l'active ou non. Désactivé, le WAF est absent de la configuration du site et ne coûte rien. Proposé désactivé à la création d'un site (mon choix, à contester) ; la liste des hôtes montre quels sites sont protégés. Quand il est activé, l'interface permet aussi de régler la taille maximale des corps hors fichiers (1 Mio par défaut) et d'autoriser `PUT` / `DELETE` pour les API.
- **Redirections, hôtes 404, streams :** même modèle.
- **Certificats :** liste avec échéances, création Let's Encrypt (HTTP-01 ou DNS-01 avec choix du fournisseur), import d'un certificat personnalisé.
- **Authentification :** annuaire local, invitations par lien, passkeys, connexion LDAP facultative (test de connexion intégré), groupes, règles d'accès par domaine.
- **Logs :** recherche plein texte et filtres (hôte, IP, code, méthode, période), affichage en direct, détail d'une requête, lien vers l'événement WAF ou CrowdSec correspondant.
- **Statistiques :** trafic, codes de réponse, top hôtes, top IP, blocages, avec choix de période.
- **Utilisateurs d'administration et journal d'audit :** qui a changé quoi, et quand.
- **Réglages :** sauvegarde et restauration, certificat de l'interface, thème clair / sombre.

Principes : mode sombre disponible ; interface d'administration pensée pour un écran d'ordinateur, pas pour un téléphone (demande de l'auteur, 2026-12-24 ; le portail des membres, lui, reste adapté aux deux) ; chaque erreur de configuration est expliquée en clair.

## Projet publié

L'auteur veut un projet publié, utilisable par d'autres. Ce que cela implique dès la phase 1 (mes propositions) :
- mises à jour sans perte : migrations de base automatiques et sauvegarde avant migration ;
- images x86_64 et ARM64 publiées, avec des versions numérotées ;
- documentation d'installation et de prise en main ;
- interface traduisible, en anglais et en français ;
- politique de signalement des failles de sécurité.

## Comportement en cas de panne

Présenté clairement dans l'interface :
- **CrowdSec indisponible :** le trafic continue de passer et un avertissement visible est affiché ; les bannissements connus restent appliqués jusqu'au prochain changement de configuration. L'option « bloquer si indisponible » est retirée : le bouncer 0.15.2 ne le permet pas. Elle pourra revenir si le module évolue.
- **WAF :** il tourne dans Caddy même. Si ses règles ne se chargent pas, la configuration est refusée et l'ancienne reste en place. Si le disque est plein, les envois de fichiers aux sites protégés échouent (500, inscrit dans le journal), même en observation ; le reste du trafic passe. Le tableau de bord prévient sous 1 Gio libre.
- **Portail d'authentification ou LDAP indisponible :** l'accès aux sites protégés est refusé (on ne laisse jamais passer sans authentification) ; les sessions déjà ouvertes continuent jusqu'à leur expiration.

## Phases

0. **Prototype de validation (court) :** Caddy compilé avec Coraza, bouncer CrowdSec et le module DNS choisi ; vérifier HTTP/3, ML-KEM, OCSP stapling, chargement à chaud, et que Coraza tient la charge avec les règles OWASP CRS. Si un point bloque, on revoit l'approche avant d'aller plus loin.
1. **Proxy et certificats :** backend, base, interface (hôtes, redirections, 404, streams, certificats, utilisateurs, audit), HTTP/3, TLS moderne.
2. **Sécurité :** WAF et CrowdSec par site, tableau de bord de l'état.
3. **Authentification :** portail, annuaire local, passkeys, LDAP facultatif, règles par domaine.
4. **Logs et statistiques :** ingestion, recherche, tableau de bord.
5. **Tunnels WireGuard** : services distants publiés par un connecteur, conteneur lancé là-bas et qui n'ouvre aucun port.

(L'ordre phases 3 et 4 est interchangeable ; la phase 5 est détaillée dans son plan, `docs/superpowers/plans/2026-12-24-gatewarden-phase5.md`, qui lui tient lieu de design.)

## Ce qui est laissé au builder

Framework de l'interface et bibliothèque de composants ; schéma de la base ; format de stockage des logs (tranché en phase 4 : une base SQLite à part, sans index plein texte, voir son plan) ; stratégie de mise à jour de Caddy ; format d'import / export de la configuration ; tests (au minimum : génération de config, API, parcours principaux de l'interface).

## Décisions prises par moi après relecture « builder » (à contester si besoin)

- **Streams TCP/UDP :** nécessitent le module `caddy-l4` dans la build de Caddy.
- **Portail d'authentification et domaines multiples :** un seul portail (ex. `auth.exemple.fr`) sert tous les sites, quel que soit leur domaine. Après la connexion, chaque site reçoit son propre cookie en échange d'un code à usage unique. Remplace, avec le plan de la phase 3, l'idée d'un cookie par domaine parent : un site compromis n'obtient ainsi rien qui vaille ailleurs, et une passkey ne s'enregistre qu'une fois.
- **Premier démarrage :** création du compte administrateur par une page d'initialisation, accessible uniquement depuis le réseau local, jamais de mot de passe par défaut.
- **Compilation de Caddy :** l'image de Gatewarden embarque une build de Caddy avec les modules nécessaires (Coraza, CrowdSec, caddy-l4, fournisseurs DNS) ; l'utilisateur n'a rien à compiler.

## Questions ouvertes (pour l'auteur)

- Fournisseurs DNS pour DNS-01 (tranché par l'auteur le 2026-12-23) : les principaux, dont OVH et Gandi, mais pas seulement. 22 sont prévus, avec RFC 2136 et acme-dns pour les serveurs auto-hébergés. Ils sont compilés dans l'image ; en ajouter un demande une nouvelle version.
- Un import depuis une base NPM existante est-il souhaité en phase 1 ?
