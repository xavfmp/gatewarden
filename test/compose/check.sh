#!/bin/sh
# Vérifie deploy/docker-compose.yml : valable tel quel, et une fois ses lignes
# facultatives activées comme la documentation le demande (retirer « # »).
# Usage : sh test/compose/check.sh
set -eu
cd "$(dirname "$0")/../.."
dir=$(mktemp -d)
trap 'rm -r "$dir"' EXIT
fail() { echo "fichier unique : $1" >&2; exit 1; }
config() { docker compose --env-file "$dir/.env" -f "$dir/docker-compose.yml" config "$@"; }

cp deploy/docker-compose.yml "$dir/"
cp deploy/.env.example "$dir/.env"
! config -q 2>/dev/null || fail "accepté sans clé CrowdSec"
# L'exemple l'emporte sur la valeur par défaut : il doit indiquer la même version.
wanted=$(sed -n 's/.*GATEWARDEN_VERSION:-\([0-9.]*\)}.*/\1/p' deploy/docker-compose.yml)
grep -qx "GATEWARDEN_VERSION=$wanted" deploy/.env.example || fail ".env.example n'indique pas la version $wanted"
sed -i 's/^GATEWARDEN_CROWDSEC_KEY=.*/GATEWARDEN_CROWDSEC_KEY=cle-de-test/' "$dir/.env"
config > "$dir/simple"
! grep -qE '51820|20000' "$dir/simple" || fail "ports facultatifs ouverts d'office"
grep -q 'host_ip: 127.0.0.1' "$dir/simple" || fail "administration ouverte à tous"

sed -i -E 's/^( +)# (- "(20000|51820)|GATEWARDEN_)/\1\2/' "$dir/docker-compose.yml"
config > "$dir/complet"
for line in 'GATEWARDEN_WIREGUARD_PORT: "51820"' 'GATEWARDEN_STREAM_PORTS: 20000-20019' 'published: "51820"' 'published: "20019"'; do
  grep -q "$line" "$dir/complet" || fail "absent une fois activé : $line"
done
echo "fichier unique : valable, avec et sans ses options"
