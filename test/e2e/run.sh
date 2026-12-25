#!/bin/sh
# Suite de bout en bout (Docker requis) : sh test/e2e/run.sh
set -eu
cd "$(dirname "$0")"

# Adresse de la machine sur le pont de Docker : « host.docker.internal » des connecteurs.
BRIDGE=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')
export BRIDGE
# remote pilote le connecteur $1, avec le fichier donné par l'API.
remote() { name=$1; shift; docker compose -p "gatewarden-e2e-$name" -f "certs/$name.yml" "$@"; }

cleanup() {
  status=$?
  for name in maison bureau; do
    [ -f "certs/$name.yml" ] || continue
    [ "$status" -eq 0 ] || remote $name logs 2>&1 | tail -20
  done
  docker rm -fv gatewarden-e2e-cible-maison gatewarden-e2e-cible-bureau gatewarden-e2e-machine >/dev/null 2>&1 || true
  for name in maison bureau; do
    [ ! -f "certs/$name.yml" ] || remote $name down -v >/dev/null 2>&1 || true
  done
  docker network rm gatewarden-e2e-services >/dev/null 2>&1 || true
  rm -f certs/second-facteur certs/maison.yml certs/bureau.yml
  [ "$status" -eq 0 ] || docker compose --profile test logs gatewarden fresh 2>&1 | tail -60
  docker compose --profile test down -v --remove-orphans >/dev/null 2>&1
  exit "$status"
}
trap cleanup EXIT

mkdir -p certs
docker compose --profile test build
# Certificat du serveur WebDAV, que Gatewarden reconnaît par SSL_CERT_DIR.
mkdir -p certs/webdav
docker run --rm -v "$PWD/certs/webdav":/out -w /out golang:1.27-alpine \
  sh -c "go run \"\$(go env GOROOT)/src/crypto/tls/generate_cert.go\" --host webdav --ca && chown $(id -u):$(id -g) *.pem && chmod 644 *.pem" 2>/dev/null
docker compose up -d upstream dnsserver pebble crowdsec lldap mailpit ntfy sftp s3 webdav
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

# Connecteurs. Le fichier de « maison » sert sans retouche ; celui de « bureau » rejoint le
# réseau Docker de sa cible, comme ses commentaires l'expliquent.
phase() { E2E_PHASE=$1 docker compose run --rm tests go test -v -count=1 -run "$2" ./...; }
phase connector-create TestConnectorCreate
docker network create gatewarden-e2e-services >/dev/null
sed -i -e '/^#    networks: /s/^#//' -e '/^#networks:/,$s/^#//' -e 's/name: jellyfin_default/name: gatewarden-e2e-services/' certs/bureau.yml
remote maison up -d
remote bureau up -d
docker run -d --name gatewarden-e2e-cible-maison --hostname maison --network gatewarden-e2e-maison_default --network-alias cible gatewarden-upstream >/dev/null
docker run -d --name gatewarden-e2e-cible-bureau --hostname bureau --network gatewarden-e2e-services --network-alias cible gatewarden-upstream >/dev/null
docker run -d --name gatewarden-e2e-machine --hostname machine -p "$BRIDGE::8080" gatewarden-upstream >/dev/null
HOST_PORT=$(docker port gatewarden-e2e-machine 8080/tcp | sed 's/.*://')
export HOST_PORT
phase connector TestConnector\$
for name in maison bureau; do
  ports=$(docker inspect -f '{{len .NetworkSettings.Ports}}' "$(remote $name ps -q connector)")
  [ "$ports" = 0 ] || { echo "le connecteur $name ouvre un port" >&2; exit 1; }
done
phase alerts-watch TestAlertsWatchConnector
remote maison stop
phase connector-down TestConnectorDown
phase alerts-down TestAlertsConnectorDown
docker compose restart gatewarden
phase alerts-restarted TestAlertsRestarted
remote maison start
phase connector-back TestConnectorBack
phase alerts-back TestAlertsConnectorBack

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

phase connector-back TestConnectorBack

# Sauvegardes automatiques vers quatre destinations. Pour vérifier l'alerte sans attendre
# trente heures, la dernière réussite vers S3, arrêté, est vieillie dans la base.
phase auto-backup TestAutoBackup\$
docker compose stop s3
docker run --rm -v gatewarden-e2e_data:/data python:3.13-alpine python -c "
import sqlite3
db = sqlite3.connect('/data/gatewarden.db', timeout=10)
db.execute(\"UPDATE backup_state SET since=since-40*3600, ok_at=ok_at-40*3600 WHERE destination='s3'\")
db.commit()"
phase auto-late TestAutoBackupLate
docker compose start s3
phase auto-back TestAutoBackupBack

# Double authentification : un second compte l'active, elle survit à une restauration, et
# la commande de secours la retire.
phase second-factor TestSecondFactor\$
E2E_PHASE=backup docker compose run --rm tests go test -v -count=1 -run TestBackupRestore ./...
phase second-factor-kept TestSecondFactorKept
docker compose exec -T gatewarden gatewarden disable-2fa Deux@exemple.test
phase second-factor-off TestSecondFactorOff
phase connector-back TestConnectorBack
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

# Ni la clé ni les codes de secours de la double authentification dans un journal.
docker compose run --rm -T --entrypoint cat tests /scratch/second-facteur >certs/second-facteur
if docker compose --profile test logs gatewarden fresh 2>&1 | grep -qFf certs/second-facteur; then
  echo "secret de la double authentification présent dans les journaux" >&2; exit 1
fi
rm certs/second-facteur

# La clé TSIG du compte DNS ne doit apparaître dans aucun journal.
if docker compose --profile test logs gatewarden fresh 2>&1 | grep -q "Z2F0ZXdhcmRlbi1lMmUtdHNpZy1rZXktMDEyMzQ1Njc="; then
  echo "secret DNS présent dans les journaux" >&2; exit 1
fi
if docker compose --profile test logs gatewarden fresh 2>&1 | grep -qE "PRIVATE KEY|MIGHAgEAMBMGByqG|ucWaaJDfXSbqiNx7|I8NnipJz|phrase secrète des tests|cle-crowdsec-e2e|mot-de-passe-lldap-e2e|gwc1_|#invite=|ne-pas-garder|chemin-secret-e2e|entete-secret-e2e|cle-secrete-s3-e2e|mot-de-passe-webdav-e2e|tk_e2e0"; then
  echo "clé ou phrase secrète présente dans les journaux" >&2; exit 1
fi
