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
dns="acmedns azure cloudflare desec digitalocean duckdns gandi godaddy googleclouddns hetzner infomaniak ionos linode namecheap netlify ovh porkbun powerdns rfc2136 route53 scaleway vultr"
for m in http.handlers.waf http.handlers.crowdsec crowdsec layer4 $(for d in $dns; do echo "dns.providers.$d"; done); do
  echo "$modules" | grep -qx "$m" || { echo "module absent : $m" >&2; exit 1; }
done
echo "image conforme : $version"
