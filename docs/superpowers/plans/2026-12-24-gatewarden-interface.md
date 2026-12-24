# Interface soignée (0.6.0)

**But :** une interface d'administration plus lisible sur grand écran : tableau de bord à
grands chiffres et graphiques, listes en tableaux, menu rangé, logo.

**Demande de l'auteur (2026-12-24) :** « soigner l'interface qui n'a pas vocation a être
exploitée sur mobile. kpi plus lisibles, graph si utile, logo ? ». Maquette et logo A
(« le G verrouillé ») validés le même jour.

**Spec :** `docs/superpowers/specs/2026-12-23-gatewarden-design.md`, « Interface ».

## Approche retenue

Garder Svelte, la palette et les polices du système, et refaire la mise en page. Écartés :
une bibliothèque de composants (poids, allure commune à tous) et une bibliothèque de
graphiques (`BarChart` suffit, et la politique de contenu reste stricte).

## Contraintes

- Aucune ressource externe. Clair et sombre. Français et anglais.
- Largeur visée : 1280 px et plus ; utilisable à 1024 px, sans débordement de la page.
- Le portail des membres ne change pas, y compris sur téléphone. Il partage `app.css`.
- Une couleur ne porte jamais seule une information.

## Tâches

1. **Serveur.** `GET /api/stats` ajoute `compared` (`{current, previous}`, heures entières
   seulement, pour comparer des durées égales ; `null` si les statistiques gardées ne
   remontent pas assez loin, ou sur 12 mois) et, pour chaque site, `bars` (requêtes par
   barre). Tous les sites sont renvoyés, plus seulement dix.
2. **Cadre.** `Logo.svelte`, `public/favicon.svg`, menu en cinq groupes, fixe au défilement,
   pages jusqu'à 1600 px de large. Le portail n'a ni logo ni icône : il est à l'auteur du site.
3. **Trafic.** `Traffic.svelte` : le nombre de requêtes et son évolution, la légende
   chiffrée, le graphique, puis quatre indicateurs (`Kpi.svelte`, courbe `Spark.svelte`).
   Commun au tableau de bord et aux statistiques.
4. **Tableau de bord.** Période au choix, trafic, sites les plus demandés, « À traiter »
   (tous les avertissements réunis), « État ».
5. **Listes.** Hôtes, streams, connecteurs, comptes DNS, membres, utilisateurs et
   certificats importés en tableaux.
6. **Essais** Go, interface, Chromium à 1440 et 1024 px (portail : 1280 et 375 px), bout en
   bout ; documentation et journal des versions.

## Points de vigilance

- Installation neuve : aucun hôte, aucune requête, aucune comparaison possible.
- Statistiques indisponibles (journal en panne) : le reste du tableau de bord s'affiche.
- Période précédente à zéro : pas de pourcentage.
- Domaine très long, hôte à plusieurs domaines, hôte désactivé ou non journalisé.
- Nom de site supprimé mais encore présent dans les statistiques.
