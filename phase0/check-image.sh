#!/bin/sh
# Vérifie que l'image du prototype contient la bonne version de Caddy et tous
# les modules attendus. Usage : sh phase0/check-image.sh
set -eu

IMAGE=gatewarden-caddy:phase0

version=$(docker run --rm "$IMAGE" caddy version)
case "$version" in
  v2.11.9*) ;;
  *) echo "version inattendue : $version" >&2; exit 1 ;;
esac

modules=$(docker run --rm "$IMAGE" caddy list-modules)
for m in http.handlers.waf http.handlers.crowdsec crowdsec layer4 dns.providers.cloudflare; do
  echo "$modules" | grep -qx "$m" || { echo "module absent : $m" >&2; exit 1; }
done
echo "image conforme : $version"
