#!/bin/sh
# Vérifie docker-compose.crowdsec.yml, ou le fichier unique de deploy/, tel qu'on l'installe : CrowdSec télécharge ses
# règles, lit le journal d'accès de Gatewarden et en comprend chaque ligne.
# Demande Internet, donc absent de l'intégration continue.
# Usage : sh test/crowdsec/check.sh <image de Gatewarden> [unique]
set -eu
cd "$(dirname "$0")/../.."
image=${1:?image de Gatewarden attendue}
files=docker-compose.yml:docker-compose.crowdsec.yml
[ "${2:-}" != unique ] || files=deploy/docker-compose.yml
dir=$(mktemp -d)
# Remplace ce qui dépend de la machine : l'image et les ports publiés.
cat > "$dir/test.yml" <<EOF
services:
  gatewarden:
    image: $image
    ports: !reset []
EOF
export GATEWARDEN_CROWDSEC_KEY=cle-de-test-0123456789
export COMPOSE_FILE="$files:$dir/test.yml"
export COMPOSE_PROJECT_NAME=gatewarden-crowdsec-check${2:+-$2}
cleanup() {
  status=$?
  [ "$status" -eq 0 ] || docker compose logs --tail 30
  docker compose down -v >/dev/null 2>&1
  rm -r "$dir"
  exit "$status"
}
trap cleanup EXIT

docker compose up -d --quiet-pull
api() { # méthode chemin corps
  docker compose exec -T gatewarden wget -q -O - --header "Content-Type: application/json" \
    ${csrf:+--header "X-CSRF-Token: $csrf"} ${cookie:+--header "Cookie: $cookie"} ${3:+--post-data "$3"} $4 "http://127.0.0.1:81$2"
}
i=0
until token=$(docker compose logs gatewarden | sed -n "s/.*jeton d'initialisation \([A-Za-z0-9_-]*\).*/\1/p") && [ -n "$token" ]; do
  i=$((i + 1)); [ "$i" -lt 30 ]; sleep 1
done
account='"email":"a@exemple.test","password":"mot de passe jetable"'
csrf='' cookie=''
api POST /api/setup "{\"token\":\"$token\",$account}" "" >/dev/null
reply=$(api POST /api/login "{$account}" -S 2>&1)
cookie=$(echo "$reply" | sed -n 's/.*[Ss]et-[Cc]ookie: \([^;]*\);.*/\1/p')
csrf=$(echo "$reply" | sed -n 's/.*"csrf":"\([^"]*\)".*/\1/p')
api POST /api/hosts '{"domains":["site.test"],"scheme":"http","targetHost":"127.0.0.1","targetPort":9,"tls":"none","enabled":true,"crowdsec":true,"crowdsecPaths":["/blocs/"]}' "" >/dev/null

# CrowdSec suit le fichier depuis sa fin : il doit être prêt avant les requêtes.
i=0
until docker compose exec -T crowdsec cscli lapi status >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -lt 90 ]; sleep 1
done
sleep 3
for n in $(seq 20); do
  docker compose exec -T gatewarden wget -q -O /dev/null --header "Host: site.test" "http://127.0.0.1/page-$n" 2>/dev/null || true
  # Chemin ignoré : aucune de ces requêtes ne doit parvenir à CrowdSec.
  docker compose exec -T gatewarden wget -q -O /dev/null --header "Host: site.test" "http://127.0.0.1/blocs/$n" 2>/dev/null || true
done
# Lignes lues, puis comprises.
i=0
while :; do
  metrics=$(docker compose exec -T crowdsec cscli metrics show acquisition -o json)
  read=$(echo "$metrics" | tr -d ' \n' | sed -n 's/.*"reads":\([0-9]*\).*/\1/p')
  parsed=$(echo "$metrics" | tr -d ' \n' | sed -n 's/.*"parsed":\([0-9]*\).*/\1/p')
  [ "${read:-0}" -lt 20 ] || break
  i=$((i + 1)); [ "$i" -lt 30 ] || { echo "lues : ${read:-0}, attendu 20 ; $metrics" >&2; exit 1; }
  sleep 1
done
[ "$read" -eq 20 ] || { echo "lues : $read au lieu de 20, chemin ignoré compris" >&2; exit 1; }
[ "${parsed:-0}" -eq "$read" ] || { echo "lues : $read, comprises : ${parsed:-0}" >&2; exit 1; }
docker compose exec -T crowdsec sh -c 'test ! -e /data' || { echo "/data visible de CrowdSec" >&2; exit 1; }
status=$(docker compose exec -T gatewarden wget -q -O - --header "Cookie: $cookie" http://127.0.0.1:81/api/security/status)
echo "$status" | grep -q '"state":"ok"' || { echo "liaison : $status" >&2; exit 1; }
echo "CrowdSec : $read lignes lues et comprises, liaison en marche"
