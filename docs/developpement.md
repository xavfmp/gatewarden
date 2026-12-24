# Développer Gatewarden

Seul Docker est nécessaire.

```sh
sh scripts/test.sh        # tests Go et interface
sh scripts/test.sh go     # Go seul (avec le vrai binaire Caddy)
sh scripts/test.sh web    # interface : tests et vérification des types
sh test/e2e/run.sh        # bout en bout : image complète, ACME de test, redémarrage
docker compose up -d --build
```

## Organisation

| Dossier | Contenu |
|---------|---------|
| `cmd/gatewarden` | Démarrage : base, Caddy, serveur de l'interface |
| `internal/store` | SQLite et migrations (`migrations/`) |
| `internal/host` | Modèle d'hôte (proxy, redirection, 404) et validation |
| `internal/stream` | Modèle de stream TCP/UDP et validation |
| `internal/caddycfg` | Configuration Caddy générée depuis les hôtes et les streams |
| `internal/certs` | État des certificats, lecture des certificats importés |
| `internal/engine` | Processus Caddy et chargement par socket Unix |
| `internal/auth` | Mots de passe, jetons, limitation |
| `internal/api` | API JSON ; `changes.go` applique un changement en tout ou rien |
| `internal/dnsprovider` | Catalogue des fournisseurs DNS |
| `web` | Interface Svelte, embarquée dans le binaire |
| `caddy/dns` | Fournisseurs DNS dont le module d'origine n'a pas de licence |
| `caddy/wasi` | Module qui branche coraza-wasilibs dans Caddy |
| `phase0` | Banc de validation du choix de Caddy |

## Ajouter un fournisseur DNS

1. `--with github.com/caddy-dns/<id>@<version>` dans le `Dockerfile` (vérifiez sa
   licence).
2. Une entrée dans `internal/dnsprovider/catalog.go` : le formulaire de
   l'interface en découle.
3. Ses libellés `dnsField.<réglage>` dans les deux fichiers de langue.
4. `phase0/check-image.sh`, puis `sh scripts/test.sh go` : Caddy y vérifie chaque
   nom de réglage.

## Règles

- Aucun secret (mot de passe, identifiant DNS, clé privée) dans une réponse de l'API, le
  journal ou les traces : les messages de Caddy passent par
  `dnsprovider.Redactor`.

- La base fait foi : si Caddy refuse une configuration, rien n'est enregistré.
- Caddy accepte sans erreur deux streams sur un même port, ou une variable
  `{env.X}` dans une cible : c'est à Gatewarden de les refuser.
- Tout texte affiché passe par `web/src/lib/locales/` (français et anglais) ; un
  test vérifie que chaque code d'erreur et chaque action du journal sont traduits.
- Tout est documenté, dans le code aussi.
- Une migration publiée ne change plus ; on en ajoute une.
