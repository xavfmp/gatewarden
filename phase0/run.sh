#!/bin/sh
# Construit le banc, lance les tests Go puis détruit le banc.
# Usage : sh phase0/run.sh [motif de tests]   (par défaut : tous)
set -eu
cd "$(dirname "$0")"
pattern=${1:-.}

trap 'docker compose --profile test down -v' EXIT
docker compose up -d --build caddy upstream
# Les fichiers écrits par go mod tidy sont rendus à l'utilisateur, pas à root.
docker compose run --rm -e OWNER="$(id -u):$(id -g)" tests \
  sh -c 'go mod tidy && chown "$OWNER" go.mod go.sum && go test ./... -count=1 -v -run "$1"' sh "$pattern"
