#!/bin/sh
# Suite de bout en bout (Docker requis) : sh test/e2e/run.sh
set -eu
cd "$(dirname "$0")"

cleanup() {
  status=$?
  [ "$status" -eq 0 ] || docker compose --profile test logs gatewarden fresh 2>&1 | tail -60
  docker compose --profile test down -v --remove-orphans >/dev/null 2>&1
  exit "$status"
}
trap cleanup EXIT

mkdir -p certs
docker compose build
docker compose up -d upstream dnsserver pebble crowdsec lldap
# Racine qui signe le certificat HTTPS de l'API de Pebble.
docker compose cp pebble:/test/certs/pebble.minica.pem certs/
docker compose up -d gatewarden

# setup_token attend le jeton d'initialisation du service $1.
setup_token() {
  for _ in $(seq 30); do
    token=$(docker compose --profile test logs "$1" 2>&1 | sed -n "s/.*jeton d'initialisation \([A-Za-z0-9_-]*\).*/\1/p" | tail -1)
    [ -n "$token" ] && { echo "$token"; return; }
    sleep 1
  done
  echo "jeton d'initialisation introuvable" >&2
  exit 1
}
SETUP_TOKEN=$(setup_token gatewarden)
export SETUP_TOKEN

docker compose run --rm tests go test -v -count=1 ${RUN:+-run "$RUN"} ./...

# CrowdSec : adresses bannies à la main (tout le réseau du banc), puis panne. Le
# redémarrage vide les bannissements que Caddy connaissait.
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' gatewarden-e2e_e2e)
docker compose exec -T crowdsec cscli decisions add --range "$subnet" --duration 1h --reason essai-e2e
E2E_PHASE=banned BANNED="$subnet" docker compose run --rm tests go test -v -count=1 -run TestCrowdSecBanned ./...
docker compose stop crowdsec lldap
docker compose restart gatewarden
E2E_PHASE=crowdsec-down docker compose run --rm tests go test -v -count=1 -run TestCrowdSecDown ./...
E2E_PHASE=ldap-down docker compose run --rm tests go test -v -count=1 -run TestLDAPDown ./...
E2E_PHASE=restart docker compose run --rm tests go test -v -count=1 -run TestRestartRestoresHosts ./...

E2E_PHASE=backup docker compose run --rm tests go test -v -count=1 -run TestBackupRestore ./...
docker compose up -d fresh
SETUP_TOKEN=$(setup_token fresh)
E2E_PHASE=fresh docker compose run --rm tests go test -v -count=1 -run TestRestoreOnFreshInstall ./...

# Ni paramètre, ni cookie, ni en-tête d'accès, ni mot de passe dans les requêtes
# enregistrées ; le chemin, lui, y est : la recherche porte bien sur le bon fichier.
docker compose exec -T gatewarden sh -c 'cat /data/logs.db*' >certs/logs.db
grep -aq chemin-de-test certs/logs.db || { echo "logs.db ne contient pas les requêtes" >&2; exit 1; }
if grep -aqE "ne-pas-garder|mot de passe des tests" certs/logs.db; then
  echo "secret présent dans logs.db" >&2; exit 1
fi
rm certs/logs.db

# La clé TSIG du compte DNS ne doit apparaître dans aucun journal.
if docker compose --profile test logs gatewarden fresh 2>&1 | grep -q "Z2F0ZXdhcmRlbi1lMmUtdHNpZy1rZXktMDEyMzQ1Njc="; then
  echo "secret DNS présent dans les journaux" >&2; exit 1
fi
if docker compose --profile test logs gatewarden fresh 2>&1 | grep -qE "PRIVATE KEY|MIGHAgEAMBMGByqG|ucWaaJDfXSbqiNx7|I8NnipJz|phrase secrète des tests|cle-crowdsec-e2e|mot-de-passe-lldap-e2e|#invite=|ne-pas-garder"; then
  echo "clé ou phrase secrète présente dans les journaux" >&2; exit 1
fi
