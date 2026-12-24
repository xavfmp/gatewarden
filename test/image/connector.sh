#!/bin/sh
# Vérifie une image du connecteur : version, licences, taille, aucun port, démarrage
# sans aucun droit et arrêt rapide.
# Usage : sh test/image/connector.sh <image> <version attendue>
set -eu
image=$1
version=$2
name=gatewarden-connector-check-$$
trap 'docker rm -fv "$name" >/dev/null 2>&1 || true' EXIT
fail() { echo "$image : $1" >&2; docker logs "$name" 2>&1 | tail -5 >&2; exit 1; }
inspect() { docker image inspect -f "$1" "$image"; }

got=$(docker run --rm --network none "$image" version)
[ "$got" = "$version" ] || fail "version $got, attendue $version"
[ "$(inspect '{{index .Config.Labels "org.opencontainers.image.version"}}')" = "$version" ] || fail "étiquette de version"
[ "$(inspect '{{.Config.User}}')" = 65534:65534 ] || fail "utilisateur"
[ "$(inspect '{{len .Config.ExposedPorts}} {{len .Config.Volumes}}')" = "0 0" ] || fail "port ou volume déclaré"
[ "$(inspect '{{.Size}}')" -lt 20000000 ] || fail "taille : $(inspect '{{.Size}}') octets"

# Jeton valable pour un Gatewarden qui n'existe pas (test/image/token.txt : clés sans usage).
token=$(cat "$(dirname "$0")/token.txt")
docker run -d --name "$name" --cap-drop ALL --security-opt no-new-privileges --read-only \
  -e GATEWARDEN_TOKEN="$token" "$image" >/dev/null
files=$(docker export "$name" | tar -tf -)
for f in connector licenses/LICENSE licenses/modules/golang.zx2c4.com/wireguard/LICENSE licenses/modules/gvisor.dev/gvisor/LICENSE; do
  echo "$files" | grep -qx "$f" || fail "fichier absent : $f"
done
for _ in $(seq 25); do
  docker logs "$name" 2>&1 | grep -q "ne répond pas sur" && break
  sleep 1
done
docker logs "$name" 2>&1 | grep -q "ne répond pas sur 192.0.2.1:51820" || fail "ne dit pas que Gatewarden est muet"
docker logs "$name" 2>&1 | grep -qF "$(echo "$token" | cut -c1-30)" && fail "jeton dans les journaux"
docker exec "$name" /connector health 2>/dev/null && fail "sain sans être connecté"
[ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || fail "s'est arrêté"
begin=$(date +%s)
docker stop -t 10 "$name" >/dev/null
[ $(($(date +%s) - begin)) -le 3 ] || fail "arrêt trop lent"
echo "$image : conforme ($version, $(inspect '{{.Architecture}}'), $(($(inspect '{{.Size}}') / 1000000)) Mo)"
