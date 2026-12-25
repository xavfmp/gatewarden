#!/bin/sh
# Essai du portail dans un vrai Chromium, avec son authentificateur virtuel :
# invitation, passkey, connexion, site ouvert ; puis un connecteur, lancé avec le jeton
# lu à l'écran.
# Usage : sh test/browser/run.sh <image de Gatewarden> [dossier des captures] [image du connecteur]
set -eu
cd "$(dirname "$0")"
image=$1
shots=${2:-$(mktemp -d)}
connector=${3:-gatewarden-connector:e2e}
handed=$(mktemp -d) # le jeton y passe du navigateur au connecteur
chmod 777 "$handed"
net=gatewarden-browser-$$
trap 'rm -rf "$handed"; docker rm -fv $net-gw $net-app $net-connector >/dev/null 2>&1 || true; docker network rm $net >/dev/null 2>&1 || true' EXIT

docker build -q -t gatewarden-browser . >/dev/null
docker build -q -t gatewarden-upstream ../../phase0/upstream >/dev/null
docker network create "$net" >/dev/null
docker run -d --name "$net-app" --network "$net" --network-alias app gatewarden-upstream >/dev/null
docker run -d --name "$net-gw" --network "$net" --network-alias gatewarden --network-alias auth.portal.test \
  --network-alias photos.site.test --network-alias blog.site.test --network-alias ferme.site.test --tmpfs /backups -e GATEWARDEN_WIREGUARD_PORT=51820 "$image" >/dev/null
for _ in $(seq 30); do
  token=$(docker logs "$net-gw" 2>&1 | sed -n "s/.*jeton d'initialisation \([A-Za-z0-9_-]*\).*/\1/p" | tail -1)
  [ -n "$token" ] && break
  sleep 1
done
(
  for _ in $(seq 120); do
    [ -s "$handed/token" ] && break
    sleep 0.5
  done
  docker run -d --name "$net-connector" --network "$net" -e GATEWARDEN_TOKEN="$(cat "$handed/token")" "$connector" >/dev/null
) &
docker run --rm --network "$net" --volumes-from "$net-gw":ro -v "$PWD":/check:ro -v "$shots":/shots -v "$handed":/handed \
  -e SETUP_TOKEN="$token" --shm-size 512m gatewarden-browser node check.mjs
