#!/bin/sh
# Vérifie une image de Gatewarden : version, modules de Caddy, licences et
# démarrage. Usage : sh test/image/check.sh <image> <version attendue>
set -eu
cd "$(dirname "$0")/../.."
image=$1
version=$2
name=gatewarden-check-$$
trap 'docker rm -fv "$name" >/dev/null 2>&1 || true' EXIT
fail() { echo "$image : $1" >&2; exit 1; }

got=$(docker run --rm "$image" version)
[ "$got" = "$version" ] || fail "version $got, attendue $version"
label=$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "$image")
[ "$label" = "$version" ] || fail "étiquette de version $label"

modules=$(docker run --rm --entrypoint caddy "$image" list-modules)
providers=$(sed -n 's/^\t{"\([a-z0-9]*\)", ".*/dns.providers.\1/p' internal/dnsprovider/catalog.go)
[ "$(echo "$providers" | wc -l)" -ge 22 ] || fail "catalogue des fournisseurs DNS illisible"
for m in http.handlers.waf http.handlers.crowdsec crowdsec layer4 $providers; do
  echo "$modules" | grep -qx "$m" || fail "module absent : $m"
done

# Les versions du pare-feu fixées par caddy/wasi l'emportent sur celles de ses dépendances.
built=$(docker run --rm --entrypoint caddy "$image" build-info)
for m in coraza/v3 coraza-coreruleset/crs/v4 coraza-coreruleset/coraza/v3; do
  v=$(awk -v m="github.com/corazawaf/$m" '$1 == m { print $2 }' caddy/wasi/go.mod)
  echo "$built" | awk -v m="github.com/corazawaf/$m" -v v="$v" '$2 == m && $3 == v { ok = 1 } END { exit !ok }' || fail "$m n'est pas en $v"
done

licences=/usr/share/licenses/gatewarden
docker run --rm --entrypoint sh "$image" -c "
  cd $licences &&
  grep -q 'AFFERO' LICENSE && grep -q '^## svelte' interface.md && grep -q 'Kazuhiko Arase' interface.md && grep -q 'Creative Commons Attribution 4.0' pays.md && [ -s modules/go/LICENSE ] &&
  ls modules/github.com/caddyserver/caddy/v2/LICENSE modules/modernc.org/sqlite/LICENSE \
    modules/github.com/go-webauthn/webauthn/LICENSE modules/github.com/go-ldap/ldap/v3/LICENSE modules/github.com/pkg/sftp/LICENSE >/dev/null &&
  [ \"\$(find modules -type f | wc -l)\" -gt 200 ]" || fail "licences incomplètes"

docker run -d --name "$name" "$image" >/dev/null
for _ in $(seq 20); do
  if docker exec "$name" wget -qO- http://127.0.0.1:81/api/health 2>/dev/null | grep -q '"ok"'; then
    echo "$image : conforme ($version, $(docker image inspect -f '{{.Architecture}}' "$image"))"
    exit 0
  fi
  sleep 1
done
docker logs "$name" 2>&1 | tail -20
fail "l'interface ne répond pas"
