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
| `internal/host` | Modèle d'hôte et validation |
| `internal/caddycfg` | Configuration Caddy générée depuis les hôtes |
| `internal/engine` | Processus Caddy et chargement par socket Unix |
| `internal/auth` | Mots de passe, jetons, limitation |
| `internal/api` | API JSON ; `changes.go` applique un changement en tout ou rien |
| `web` | Interface Svelte, embarquée dans le binaire |
| `caddy/wasi` | Module qui branche coraza-wasilibs dans Caddy |
| `phase0` | Banc de validation du choix de Caddy |

## Règles

- La base fait foi : si Caddy refuse une configuration, rien n'est enregistré.
- Tout texte affiché passe par `web/src/lib/locales/` (français et anglais) ; un
  test vérifie que chaque code d'erreur du serveur est traduit.
- Tout est documenté, dans le code aussi.
- Une migration publiée ne change plus ; on en ajoute une.
