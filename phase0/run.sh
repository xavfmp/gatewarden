#!/bin/sh
# Construit le banc, lance les tests Go puis détruit le banc.
# Usage : sh phase0/run.sh [motif de tests]   (par défaut : tous)
set -eu
cd "$(dirname "$0")"
pattern=${1:-.}

trap 'docker compose --profile test down -v' EXIT
mkdir -p certs
docker compose up -d --build caddy upstream pebble ocsp crowdsec
# Racine qui signe le certificat HTTPS de l'API de Pebble.
docker compose cp pebble:/test/certs/pebble.minica.pem certs/
# Attendre que le répondeur OCSP ait créé les certificats.
i=0
until [ -s certs/leaf.pem ] && docker compose logs ocsp | grep -q -i 'waiting\|accept'; do
  i=$((i + 1)); [ "$i" -lt 60 ] || { docker compose logs ocsp; exit 1; }
  sleep 1
done
# Attendre que l'API locale de CrowdSec réponde.
i=0
until docker compose exec -T crowdsec cscli lapi status >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -lt 60 ] || { docker compose logs crowdsec; exit 1; }
  sleep 1
done

# run_tests <passe CrowdSec> <motif>
# --no-deps : sinon Compose relance les services arrêtés, dont CrowdSec.
# Les fichiers écrits par go mod tidy sont rendus à l'utilisateur, pas à root.
run_tests() {
  docker compose run --rm --no-deps -e OWNER="$(id -u):$(id -g)" -e CROWDSEC_PHASE="$1" tests \
    sh -c 'go mod tidy && chown "$OWNER" go.mod go.sum && go test ./... -count=1 -v -run "$1"' sh "$2"
}
# selected <nom> : le motif demandé inclut-il ce test ?
selected() { echo "$1" | grep -qE "$pattern"; }

run_tests allowed "$pattern"
if selected TestCrowdSecBanned; then
  docker compose exec -T crowdsec cscli decisions add --ip 172.30.0.10
  run_tests banned TestCrowdSecBanned
  docker compose exec -T crowdsec cscli decisions delete --ip 172.30.0.10
fi
if selected TestCrowdSecDownFailOpen || selected TestCrowdSecDownLiveModeFailsOpen; then
  docker compose stop crowdsec
  # Redémarrer Caddy vide les décisions gardées en mémoire.
  docker compose restart caddy
  run_tests down 'TestCrowdSecDown'
fi
