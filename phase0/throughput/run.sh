#!/bin/sh
# Mesure le débit maximal de Caddy limité à 2 cœurs, avec et sans WAF.
# Usage : sh phase0/throughput/run.sh
set -eu
cd "$(dirname "$0")/.."
files="-f docker-compose.yml -f throughput/compose.yml"
stats=$(mktemp)
sampler=
trap '[ -z "$sampler" ] || kill "$sampler" 2>/dev/null; rm -f "$stats"; docker compose $files --profile test down -v' EXIT

mkdir -p certs
docker compose $files up -d --build caddy upstream
for scenario in get-off get-on json-off json-on; do
  : > "$stats"
  (while :; do
    docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' gatewarden-phase0-caddy-1 >> "$stats" 2>/dev/null || true
    sleep 1
  done) &
  sampler=$!
  docker compose $files run --rm --no-deps -e THROUGHPUT="$scenario" tests \
    go test ./... -count=1 -v -run '^TestThroughput$'
  kill "$sampler"; sampler=
  # Un processeur de Caddy proche de 200 % confirme que c'est lui qui limite.
  echo "RESULTAT $scenario processeur max de Caddy : $(sort -gr "$stats" | head -1)"
done
