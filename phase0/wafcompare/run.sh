#!/bin/sh
# Compare trois WAF sur le banc : OWASP CRS avec Coraza (crs), le même accéléré
# par coraza-wasilibs (crs-wasi) et CrowdSec AppSec (appsec).
# Usage : sh phase0/wafcompare/run.sh
set -eu
cd "$(dirname "$0")/.."
files="-f docker-compose.yml -f wafcompare/compose.yml"
trap 'docker compose $files --profile test down -v' EXIT

mkdir -p certs
for engine in crs crs-wasi appsec; do
  export WASI=0
  [ "$engine" = crs-wasi ] && export WASI=1
  docker compose $files up -d --build caddy upstream crowdsec
  i=0
  until docker compose $files exec -T crowdsec cscli lapi status >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -lt 120 ] || { docker compose $files logs crowdsec; exit 1; }
    sleep 1
  done
  docker compose $files run --rm --no-deps -e WAF_ENGINE="$engine" tests \
    go test ./... -count=1 -v -run '^TestCompare'
  docker compose $files --profile test down
done
