#!/bin/sh
# Construit le banc, lance les tests Go puis détruit le banc.
# Usage : sh phase0/run.sh [motif de tests]   (par défaut : tous)
set -eu
cd "$(dirname "$0")"
pattern=${1:-.}

trap 'docker compose --profile test down -v' EXIT
mkdir -p certs
docker compose up -d --build caddy upstream pebble ocsp
# Racine qui signe le certificat HTTPS de l'API de Pebble.
docker compose cp pebble:/test/certs/pebble.minica.pem certs/
# Attendre que le répondeur OCSP ait créé les certificats.
i=0
until [ -s certs/leaf.pem ] && docker compose logs ocsp | grep -q -i 'waiting\|accept'; do
  i=$((i + 1)); [ "$i" -lt 60 ] || { docker compose logs ocsp; exit 1; }
  sleep 1
done
# Les fichiers écrits par go mod tidy sont rendus à l'utilisateur, pas à root.
docker compose run --rm -e OWNER="$(id -u):$(id -g)" tests \
  sh -c 'go mod tidy && chown "$OWNER" go.mod go.sum && go test ./... -count=1 -v -run "$1"' sh "$pattern"
