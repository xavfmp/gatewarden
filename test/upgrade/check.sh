#!/bin/sh
# Mise à jour réelle depuis une version publiée : ses sites, ses protections et ses
# comptes restent intacts, tout reste public, et sa sauvegarde se restaure sans toucher
# aux requêtes enregistrées depuis.
# Usage : sh test/upgrade/check.sh <image> [version publiée, ou image « nom:étiquette »]
set -eu
new=$1
case ${2:-0.5.0} in *:*) old=$2 ;; *) old=ghcr.io/xavfmp/gatewarden:${2:-0.5.0} ;; esac
name=gatewarden-upgrade-$$
dir=$(mktemp -d)
trap 'docker rm -fv $name $name-restored >/dev/null 2>&1 || true; docker volume rm $name >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
fail() { echo "mise à jour : $1" >&2; docker logs "${container:-$name}" 2>&1 | tail -20 >&2; exit 1; }

# start lance l'image $2 sous le nom $1, avec les options $3…, et attend l'interface.
start() {
  container=$1 image=$2; shift 2
  docker run -d --name "$container" "$@" "$image" >/dev/null
  for _ in $(seq 40); do
    docker exec "$container" wget -qO- http://127.0.0.1:81/api/health 2>/dev/null | grep -q '"ok"' && return
    sleep 0.5
  done
  fail "$image ne démarre pas"
}
# call appelle l'API de $1 : méthode, chemin, corps ; la session est dans $dir.
call() {
  docker run --rm --network "container:$1" -v "$dir":/s curlimages/curl -sS -b /s/$1 -c /s/$1 -X "$2" \
    -H 'Content-Type: application/json' -H "X-CSRF-Token: $(cat "$dir/csrf-$1" 2>/dev/null)" ${4:+-d "$4"} "http://127.0.0.1:81$3"
}
# try_login se connecte à $1, ou échoue.
try_login() {
  call "$1" POST /api/login "$account" | sed -n 's/.*"csrf":"\([^"]*\)".*/\1/p' >"$dir/csrf-$1"
  [ -s "$dir/csrf-$1" ]
}
login() { try_login "$1" || fail "connexion refusée par $1"; }
# settings écrit les sites de $1, sans ce que l'ancienne version ne connaît pas.
settings() {
  call "$1" GET /api/hosts | docker run --rm -i node:26-alpine node -e '
    const hosts = JSON.parse(require("fs").readFileSync(0));
    for (const h of hosts) {
      if (h.access !== undefined && h.access !== "public") { console.log("site fermé", h.domains); }
      if (h.connectorId !== undefined && h.connectorId !== null) { console.log("connecteur inattendu", h.domains); }
      if (h.log !== undefined && h.log !== "full") { console.log("requêtes non gardées", h.domains); }
      if (h.pageTitle || h.pageMessage || h.pageHtml) { console.log("page inattendue", h.domains); }
      if (h.wafPaths?.length) { console.log("chemin sans pare-feu inattendu", h.domains); }
      if (h.crowdsecPaths?.length) { console.log("chemin ignoré par CrowdSec inattendu", h.domains); }
      for (const k of Object.keys(h)) if (k.startsWith("access") || k.startsWith("page") || k === "log" || k === "wafPaths" || k === "crowdsecPaths" || k === "connectorId") delete h[k];
      console.log(JSON.stringify(h));
    }'
}
chmod 777 "$dir"
account='{"email":"essai@exemple.test","password":"mot de passe du banc"}'

docker volume create "$name" >/dev/null
start "$name" "$old" -v "$name":/data
token=$(docker logs "$name" 2>&1 | sed -n "s/.*jeton d'initialisation \([A-Za-z0-9_-]*\).*/\1/p" | tail -1)
call "$name" POST /api/setup "{\"token\":\"$token\",${account#\{}" >/dev/null
login "$name"
site='"scheme":"http","targetHost":"127.0.0.1","targetPort":81,"tls":"internal","forceHttps":true,"enabled":true'
call "$name" POST /api/hosts "{\"domains\":[\"a.test\",\"b.test\"],$site,\"waf\":\"block\",\"wafExclusions\":[942100]}" | grep -q '"id"' || fail "site refusé"
call "$name" POST /api/hosts "{\"kind\":\"notfound\",\"domains\":[\"c.test\"],\"tls\":\"internal\",\"enabled\":true}" | grep -q '"id"' || fail "domaine refusé"
settings "$name" >"$dir/before"
[ "$(wc -l <"$dir/before")" = 2 ] || fail "sites de départ absents"
echo "phrase secrète du banc" | docker exec -i "$name" gatewarden backup >"$dir/old.age"

docker rm -f "$name" >/dev/null
start "$name" "$new" -v "$name":/data
settings "$name" >"$dir/after" # la session ouverte en ancienne version vaut encore
cmp "$dir/before" "$dir/after" || { diff "$dir/before" "$dir/after"; fail "sites modifiés"; }
call "$name" GET /api/me | grep -q '"secondFactor":false,"required":false' || fail "double authentification non demandée"
login "$name" # le mot de passe suffit toujours
[ "$(call "$name" GET /api/members)" = "[]" ] || fail "membres inattendus"
call "$name" GET /api/alerts | grep -q '"channels":0' || fail "une alerte partirait sans avoir été demandée"
call "$name" GET /api/backup/auto | grep -q '"states":{},"next":0' || fail "une sauvegarde partirait sans avoir été demandée"
call "$name" GET /api/monitoring | grep -q '"enabled":false' || fail "supervision ouverte sans avoir été demandée"
[ "$(call "$name" GET /api/security/allowed)" = "[]" ] || fail "adresse autorisée sans avoir été demandée"
# visit demande c.test à $1, et seen attend que la requête y soit enregistrée.
visit() {
  docker run --rm --network "container:$1" curlimages/curl -sSk -o /dev/null -w '%{http_code}' --resolve c.test:443:127.0.0.1 https://c.test/avant
}
seen() {
  for _ in $(seq 20); do
    call "$1" GET '/api/requests?site=c.test&text=/avant' | grep -q '"status":404' && return
    sleep 0.5
  done
  fail "requête absente de $1"
}
status=$(visit "$name")
[ "$status" = 404 ] || fail "c.test répond $status"
seen "$name"
echo "mise à jour depuis $old : sites, pare-feu et comptes intacts"

start "$name-restored" "$new"
token=$(docker logs "$name-restored" 2>&1 | sed -n "s/.*jeton d'initialisation \([A-Za-z0-9_-]*\).*/\1/p" | tail -1)
docker run --rm --network "container:$name-restored" -v "$dir":/s curlimages/curl -sS -F "token=$token" \
  -F 'passphrase=phrase secrète du banc' -F 'file=@/s/old.age' http://127.0.0.1:81/api/setup/restore >"$dir/restore"
for _ in $(seq 40); do
  if try_login "$name-restored" 2>/dev/null; then break; fi
  sleep 0.5
done
settings "$name-restored" >"$dir/after"
cmp "$dir/before" "$dir/after" || { cat "$dir/restore"; fail "sauvegarde mal restaurée"; }
echo "sauvegarde de $old restaurée : identique"

# Sur l'installation mise à jour, la même sauvegarde laisse les requêtes en place.
instance() { docker exec "$name" wget -qSO- http://127.0.0.1:81/api/health 2>&1 | sed -n 's/.*X-Gatewarden-Instance: //p'; }
before=$(instance)
docker run --rm --network "container:$name" -v "$dir":/s curlimages/curl -sS -b "/s/$name" -H "X-CSRF-Token: $(cat "$dir/csrf-$name")" \
  -F 'password=mot de passe du banc' -F 'passphrase=phrase secrète du banc' -F 'file=@/s/old.age' http://127.0.0.1:81/api/restore >"$dir/restore"
for _ in $(seq 40); do
  now=$(instance)
  if [ -n "$now" ] && [ "$now" != "$before" ]; then break; fi
  sleep 0.5
done
[ -n "$now" ] && [ "$now" != "$before" ] || { cat "$dir/restore"; fail "pas de redémarrage après la restauration"; }
login "$name"
seen "$name"
echo "requêtes gardées après la restauration"
