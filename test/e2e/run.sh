#!/bin/sh
# Suite de bout en bout (Docker requis) : sh test/e2e/run.sh
set -eu
cd "$(dirname "$0")"

cleanup() {
  status=$?
  [ "$status" -eq 0 ] || docker compose logs gatewarden 2>&1 | tail -40
  docker compose --profile test down -v --remove-orphans >/dev/null 2>&1
  exit "$status"
}
trap cleanup EXIT

mkdir -p certs
docker compose build
docker compose up -d upstream dnsserver pebble
# Racine qui signe le certificat HTTPS de l'API de Pebble.
docker compose cp pebble:/test/certs/pebble.minica.pem certs/
docker compose up -d gatewarden

SETUP_TOKEN=""
for _ in $(seq 30); do
  SETUP_TOKEN=$(docker compose logs gatewarden 2>&1 | sed -n "s/.*jeton d'initialisation \([A-Za-z0-9_-]*\).*/\1/p" | tail -1)
  [ -n "$SETUP_TOKEN" ] && break
  sleep 1
done
[ -n "$SETUP_TOKEN" ] || { echo "jeton d'initialisation introuvable" >&2; exit 1; }
export SETUP_TOKEN

docker compose run --rm tests go test -v -count=1 ./...
# La clé TSIG du compte DNS ne doit apparaître dans aucun journal.
if docker compose logs gatewarden 2>&1 | grep -q "Z2F0ZXdhcmRlbi1lMmUtdHNpZy1rZXktMDEyMzQ1Njc="; then
  echo "secret DNS présent dans les journaux" >&2; exit 1
fi
if docker compose logs gatewarden 2>&1 | grep -qE "PRIVATE KEY|MIGHAgEAMBMGByqG|ucWaaJDfXSbqiNx7|I8NnipJz"; then
  echo "clé privée présente dans les journaux" >&2; exit 1
fi
docker compose restart gatewarden
E2E_PHASE=restart docker compose run --rm tests go test -v -count=1 -run TestRestartRestoresHosts ./...
